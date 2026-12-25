//! Tab completion that knows which networks and peers you actually have.
//!
//! A generated script can only offer what was true when it was written, which
//! for `ray leave` or `ray ping` is nothing at all: those arguments are free-form
//! strings whose values live in the daemon. So the installed file is a stub that
//! asks this binary on every tab, and the answers come from the same
//! `IpcMessage::Status` the rest of the CLI uses.
//!
//! Two rules shape everything here, because this code runs on a keystroke:
//!
//! - A tab never starts the daemon. No socket means no candidates, not a
//!   daemon launched because someone pressed a key.
//! - A tab never blocks the shell. `ipc::connect` has no timeout of its own, so
//!   every round trip runs under [`BUDGET`]; a wedged daemon costs a pause, not
//!   a hung terminal.
//!
//! The install side lives here too. `sudo ray up` writes these stubs into the
//! directories the shells already search, so completion is simply there after an
//! install, with nothing to source and no rc file to edit.
//!
//! One upstream behaviour worth knowing: a command's visible aliases share its
//! completion id, and clap_complete shows only the first of a shared id after
//! sorting by value. So `ray <TAB>` lists `status` as `ls` and `kick` as
//! `boot`. Every name it shows is a real command and typing the canonical one
//! still completes it (`tests/completions.rs` pins both), so this is cosmetic;
//! it is not something this module chooses.

use std::ffi::OsStr;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use clap::CommandFactory as _;
use clap_complete::engine::{ArgValueCandidates, ArgValueCompleter, CompletionCandidate};
use clap_complete::{CompleteEnv, Shell};

use crate::Cli;
use crate::*;

use ipc::{IpcMessage, NetworkStatus, NodeKey, NodeStatus};

use super::files::format_size;

/// The environment variable the installed stub sets to ask for completions.
const VAR: &str = "COMPLETE";

/// How long the daemon gets to answer. It is a unix socket and a running
/// process; longer than this means something is wrong, and a tab is not the
/// place to find out.
const BUDGET: Duration = Duration::from_millis(300);

/// DESTDIR-style prefix for the system-wide install paths. Set by the tests;
/// also what a packager would reach for.
const DESTDIR_VAR: &str = "RAYFISH_COMPLETION_DIR";

/// Answer a completion request and exit, or return and let the CLI run.
///
/// Called before the runtime starts and before the arguments are parsed: a
/// completion request is not a command line this parser would accept, and the
/// completers below want a runtime of their own.
pub(crate) fn intercept() {
    #[cfg(target_os = "linux")]
    if std::env::var_os(VAR).is_some()
        && std::env::args_os().any(|argument| argument == "--rootless")
        && rayfish::instance::select_rootless().is_err()
    {
        return;
    }
    CompleteEnv::with_factory(Cli::command).var(VAR).complete();
}

// ---------------------------------------------------------------------------
// Completers
// ---------------------------------------------------------------------------

/// Network names, for the ~25 arguments that name one.
///
/// Includes networks joined but not yet admitted (`pending_networks`): they are
/// exactly what you would name in a `ray leave` to give up waiting.
pub(crate) fn networks() -> ArgValueCompleter {
    completer(|| plain(network_names()))
}

/// Network names, plus `*` for commands that apply across all shared networks.
pub(crate) fn networks_or_any() -> ArgValueCompleter {
    completer_or_any(|| plain(network_names()))
}

/// Peers, scoped to the network already named on the line when there is one.
pub(crate) fn peers() -> ArgValueCompleter {
    completer(|| peer_candidates(PeerFilter::Any))
}

/// Peers, plus the `*` every rule-shaped argument accepts as "anyone".
pub(crate) fn peers_or_any() -> ArgValueCompleter {
    completer_or_any(|| peer_candidates(PeerFilter::Any))
}

/// Only the peers advertising themselves as exit nodes, for `exit-node use`.
pub(crate) fn exit_peers() -> ArgValueCompleter {
    completer(|| peer_candidates(PeerFilter::ExitNodes))
}

/// This user's other paired devices, for `ray unpair`.
pub(crate) fn paired_devices() -> ArgValueCompleter {
    completer(|| {
        let devices = ask(IpcMessage::ListPairedDevices, |reply| match reply {
            IpcMessage::PairedDevices { devices } => Some(devices),
            _ => None,
        })
        .unwrap_or_default();
        devices
            .into_iter()
            .map(|d| (peer_value(d.hostname, &d.short_id), d.networks.join(", ")))
            .collect()
    })
}

/// Peers waiting for admission, for `ray requests <net> accept|deny <name>`.
pub(crate) fn join_requests() -> ArgValueCompleter {
    completer(|| {
        let Some(network) = scoped_network() else {
            return Vec::new();
        };
        waiting_peers(IpcMessage::Requests { network })
    })
}

/// Peers waiting for a direct link, for `ray connect approve <name>`.
pub(crate) fn connect_requests() -> ArgValueCompleter {
    completer(|| waiting_peers(IpcMessage::Connections))
}

/// Requests this node sent and is still retrying, for `ray connect cancel`.
pub(crate) fn outgoing_connects() -> ArgValueCompleter {
    ArgValueCompleter::new(|current: &OsStr| {
        let outgoing = ask(IpcMessage::Connections, |reply| match reply {
            IpcMessage::PendingRequests { outgoing, .. } => Some(outgoing),
            _ => None,
        })
        .unwrap_or_default();
        described(
            current,
            outgoing
                .into_iter()
                .map(|req| (req.short_id, format!("sent, waiting {}s", req.waiting_secs))),
        )
    })
}

/// The two queues share a reply type, and a joiner and a would-be peer read
/// the same on screen: an id, who it is, and how long they have been waiting.
fn waiting_peers(request: IpcMessage) -> Rows {
    let requests = ask(request, |reply| match reply {
        IpcMessage::PendingRequests { requests, .. } => Some(requests),
        _ => None,
    })
    .unwrap_or_default();
    request_rows(requests)
}

fn request_rows(requests: Vec<ipc::PendingRequestInfo>) -> Rows {
    requests
        .into_iter()
        .map(|req| {
            let value = peer_value(req.hostname.clone(), &req.short_id);
            let who = req.hostname.unwrap_or_else(|| "unnamed".to_string());
            (
                value,
                format!("{who}, {}, waiting {}s", req.short_id, req.waiting_secs),
            )
        })
        .collect()
}

/// Invites still worth revoking, for `ray invite <net> revoke <id>`.
///
/// Pending only: a redeemed, expired or already-revoked code is not something
/// `revoke` has anything left to do with.
///
/// Unlike the queues above, `InviteList` is not an open read, so this answers
/// for root and the operator and comes back empty for anyone else, which is the
/// same set that can run the command it completes.
pub(crate) fn invite_ids() -> ArgValueCompleter {
    completer(|| {
        let Some(network) = scoped_network() else {
            return Vec::new();
        };
        let invites = ask(IpcMessage::InviteList { network }, |reply| match reply {
            IpcMessage::InviteListResponse { invites } => Some(invites),
            _ => None,
        })
        .unwrap_or_default();
        invites
            .into_iter()
            .filter(|invite| invite.status == "pending")
            .map(|invite| {
                let kind = match invite.reusable {
                    true => "reusable",
                    false => "one-time",
                };
                let help = match invite.hostname {
                    Some(host) => format!("{kind}, bound to {host}"),
                    None => kind.to_string(),
                };
                (invite.id, help)
            })
            .collect()
    })
}

/// Incoming transfers awaiting a decision, for `ray files accept|reject <id>`.
pub(crate) fn incoming_files() -> ArgValueCompleter {
    completer(|| {
        let (files, _) = file_queues();
        files
            .into_iter()
            .map(|file| {
                (
                    file.id.to_string(),
                    format!(
                        "{} from {}, {}",
                        file.filename,
                        file.from,
                        format_size(file.size)
                    ),
                )
            })
            .collect()
    })
}

/// Sends still queued for an offline peer, for `ray files cancel <id>`.
///
/// The outbox, not the inbox: cancelling takes back something of ours that has
/// not left yet, and offering an incoming id here would only ever fail.
pub(crate) fn queued_sends() -> ArgValueCompleter {
    completer(|| {
        let (_, outbox) = file_queues();
        outbox
            .into_iter()
            .map(|file| {
                (
                    file.id.to_string(),
                    format!(
                        "{} to {}, {}",
                        file.filename,
                        file.peer,
                        format_size(file.size)
                    ),
                )
            })
            .collect()
    })
}

fn file_queues() -> (Vec<ipc::PendingFileInfo>, Vec<ipc::OutboxFileInfo>) {
    ask(IpcMessage::ListFiles, |reply| match reply {
        IpcMessage::FileList { files, outbox, .. } => Some((files, outbox)),
        _ => None,
    })
    .unwrap_or_default()
}

/// Rule positions, for `ray firewall remove <index>`.
///
/// An index means nothing without the rule it points at, and the list is
/// renumbered by every removal, so each candidate carries the rule it would
/// take out.
pub(crate) fn firewall_rules() -> ArgValueCompleter {
    completer(|| {
        let rules = ask(IpcMessage::FirewallShow, |reply| match reply {
            IpcMessage::FirewallState { rules, .. } => Some(rules),
            _ => None,
        })
        .unwrap_or_default();
        rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                (
                    index.to_string(),
                    format!(
                        "{} {} {} {} {}",
                        rule.direction, rule.action, rule.protocol, rule.port, rule.peer
                    ),
                )
            })
            .collect()
    })
}

/// Node-local aliases on the network named on the line, for `alias remove`.
pub(crate) fn aliases() -> ArgValueCompleter {
    completer(|| {
        let networks = status().map(|(nets, _)| nets).unwrap_or_default();
        let named = scope(&networks);
        let found = networks
            .iter()
            .filter(|net| named.is_none_or(|name| name == net.name))
            .flat_map(|net| net.aliases.iter())
            .map(|(alias, identity)| (alias.clone(), identity.clone()));
        found.collect()
    })
}

/// `ray ephemeral <net> <arg>`: a duration, or the two words that aren't one.
///
/// Suggestions only. The argument takes any `Nh`/`Nd`/`Nw` duration, so this
/// must not restrict what is accepted the way a `PossibleValuesParser` would.
pub(crate) fn ephemeral_args() -> ArgValueCompleter {
    completer(|| plain(["show", "off", "24h", "7d", "30d"].map(String::from)))
}

/// A fixed set of words the argument accepts, for an argument the parser still
/// takes anything for.
///
/// Suggestions, deliberately not a `PossibleValuesParser`: the on/off arguments
/// also accept `true`/`yes`/`1`, and the settings keys report their own error
/// naming the valid ones. Completion should make the common spelling one tab
/// away without narrowing what the command accepts.
pub(crate) fn words(values: &'static [&'static str]) -> ArgValueCandidates {
    ArgValueCandidates::new(move || {
        values
            .iter()
            .map(|word| CompletionCandidate::new(*word))
            .collect()
    })
}

/// Every node-scoped settings key, described by the registry that defines it.
///
/// `NodeKey::all()` is the same iterator `ray config get` lists and
/// `settings::node_key_help` documents, so a key added to the registry appears
/// on tab with its description and needs no edit here. No IPC either: the key
/// namespace is compiled in, so this answers with the daemon stopped.
pub(crate) fn node_settings_keys() -> ArgValueCandidates {
    ArgValueCandidates::new(|| {
        NodeKey::all()
            .map(|key| CompletionCandidate::new(key.name()).help(Some(key.help().into())))
            .collect()
    })
}

/// The values a settings key accepts, for `ray config set <key> <TAB>`.
///
/// Read off the key's own help text, whose convention is to end with the domain
/// in parentheses: `(on|off)`, `(allow|deny)`. Anything that isn't a list of
/// bare words is a free-form value (a path, a URL list, a uid) and gets no
/// suggestions rather than a wrong one. Deriving it this way means the registry
/// stays the only place a key is described.
pub(crate) fn settings_values() -> ArgValueCandidates {
    ArgValueCandidates::new(|| {
        let words = line_words();
        let Some(key) = NodeKey::all().find(|k| words.iter().any(|w| w == k.name())) else {
            return Vec::new();
        };
        domain_of(key.help())
            .into_iter()
            .map(CompletionCandidate::new)
            .collect()
    })
}

/// The `(a|b)` domain at the end of a settings key's help, if it is one.
///
/// Kept free of I/O so the convention it relies on can be tested against every
/// key the registry actually defines.
fn domain_of(help: &str) -> Vec<String> {
    let Some(inner) = help
        .rsplit_once('(')
        .map(|(_, tail)| tail)
        .and_then(|tail| tail.strip_suffix(')'))
    else {
        return Vec::new();
    };
    let words: Vec<String> = inner.split('|').map(str::to_string).collect();
    let bare = |word: &String| {
        !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    match words.len() > 1 && words.iter().all(bare) {
        true => words,
        false => Vec::new(),
    }
}

enum PeerFilter {
    Any,
    ExitNodes,
}

fn peer_candidates(filter: PeerFilter) -> Rows {
    let Some((networks, _)) = status() else {
        return Vec::new();
    };
    // The completer is handed the current word and nothing else, so the network
    // this peer belongs to has to be read back off the line being completed.
    peer_rows(&networks, scope(&networks), filter)
}

fn peer_rows(networks: &[NetworkStatus], named: Option<&str>, filter: PeerFilter) -> Rows {
    let mut found: Rows = networks
        .iter()
        .filter(|net| named.is_none_or(|name| name == net.name))
        .flat_map(|net| net.peers.iter())
        .filter(|peer| match filter {
            PeerFilter::Any => true,
            PeerFilter::ExitNodes => peer.exit_node,
        })
        .filter_map(|peer| {
            let name = peer.hostname.clone()?;
            let name = peer_value(Some(name), &peer.endpoint_id.fmt_short().to_string());
            Some((name, format!("{}, {}", peer.ipv6, peer.state)))
        })
        .collect();
    if matches!(filter, PeerFilter::Any) {
        for net in networks
            .iter()
            .filter(|net| named.is_none_or(|name| name == net.name))
        {
            for (alias, identity) in &net.aliases {
                if !found.iter().any(|(name, _)| name == alias) {
                    found.push((alias.clone(), format!("alias for {identity}")));
                }
            }
        }
    }
    // The same device is on the roster of every network it shares with us, and
    // a list that repeats a hostname three times is worse than useless.
    found.sort();
    found.dedup_by(|a, b| a.0 == b.0);

    found
}

/// The network named on the line being completed, if exactly one is.
///
/// A completer only receives the current word, but the whole line sits in this
/// process's own arguments, after the `--` that separates our invocation from
/// theirs:
///
/// ```text
/// ray -- ray kick homelab lap
/// ```
///
/// Rather than counting positionals across the 25 commands that take a network,
/// intersect the typed words with the names we know. One match scopes the
/// answer; none or several leaves every peer on offer, which is the right
/// fallback in both directions.
fn scope(networks: &[NetworkStatus]) -> Option<&str> {
    let words = line_words();
    let mut named = networks
        .iter()
        .map(|net| net.name.as_str())
        .filter(|name| words.iter().any(|word| word == name));
    let first = named.next()?;
    named.next().is_none().then_some(first)
}

/// [`scope`] as an owned name, for the completers whose request carries one.
///
/// Two round trips rather than one, because the network has to be recognised
/// before it can be asked about. Both are unix-socket reads against a live
/// process, and each has [`BUDGET`] of its own.
fn scoped_network() -> Option<String> {
    let (networks, _) = status()?;
    scope(&networks).map(str::to_string)
}

fn line_words() -> Vec<String> {
    std::env::args_os()
        .skip_while(|arg| arg != "--")
        .skip(1)
        .filter_map(|arg| arg.into_string().ok())
        .collect()
}

/// Network names from the daemon, or from the config it would have loaded.
///
/// The offline fallback is what makes `sudo ray leave <TAB>` work with the
/// service stopped. It is only ever a fallback: on Linux `/etc/rayfish` is
/// `0750 root:rayfish`, so an unprivileged shell cannot read it and the daemon
/// is the only source there.
fn network_names() -> Vec<String> {
    if let Some((networks, pending)) = status() {
        let mut names: Vec<String> = networks.into_iter().map(|net| net.name).collect();
        names.extend(pending);
        return names;
    }
    config::load_for_read()
        .map(|cfg| cfg.networks.into_iter().map(|net| net.name).collect())
        .unwrap_or_default()
}

/// The daemon's view of the world, or `None` if it cannot give one in time.
///
/// Every failure is the same answer here: nothing to offer. A tab is not the
/// place to explain that the daemon is down.
fn status() -> Option<(Vec<NetworkStatus>, Vec<String>)> {
    ask(IpcMessage::Status, |reply| match reply {
        IpcMessage::StatusResponse(NodeStatus {
            networks,
            pending_networks,
            ..
        }) => Some((networks, pending_networks)),
        _ => None,
    })
}

/// One request, one reply, within [`BUDGET`].
///
/// Reads only, and the open ones wherever there is a choice:
/// `Daemon::check_authorized` lets `Status` and friends through for any local
/// uid, so completion works without sudo. A read it gates (`InviteList`) is
/// still worth asking, since the reply is an error rather than a hang and the
/// users it answers for are the ones who can run the command anyway.
fn ask<T>(request: IpcMessage, reply: impl FnOnce(IpcMessage) -> Option<T>) -> Option<T> {
    blocking(BUDGET, async {
        #[cfg(target_os = "linux")]
        if !std::env::args_os().any(|argument| argument == "--system") {
            rayfish::instance::detect_rootless().await.ok()?;
        }
        // No socket means no daemon. Connecting would not start one, but
        // `ipc::connect`'s error path is slower than an existence check and
        // this runs on a keystroke.
        if !ipc::socket_path().exists() {
            return None;
        }
        let mut stream = ipc::connect().await.ok()?;
        ipc::send(&mut stream, request).await.ok()?;
        reply(ipc::recv(&mut stream).await.ok()?)
    })
    .flatten()
}

/// Run one async errand to completion, or give up on it.
///
/// Completion happens before the CLI's runtime exists (see `main`), so there is
/// no runtime to be inside of here, and building one is allowed.
fn blocking<T>(budget: Duration, work: impl Future<Output = T>) -> Option<T> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(async { tokio::time::timeout(budget, work).await.ok() })
}

/// What a completer hands back: each value with its description, which may be
/// empty. [`described`] turns rows into candidates, so no completer can offer a
/// value that skipped its check.
type Rows = Vec<(String, String)>;

fn completer(rows: impl Fn() -> Rows + Send + Sync + 'static) -> ArgValueCompleter {
    ArgValueCompleter::new(move |current: &OsStr| described(current, rows()))
}

/// [`completer`], plus the built-in `*`.
fn completer_or_any(rows: impl Fn() -> Rows + Send + Sync + 'static) -> ArgValueCompleter {
    ArgValueCompleter::new(move |current: &OsStr| {
        let mut found = described(current, rows());
        let shell = std::env::var_os(VAR);
        let any = CompletionCandidate::new(any_value(shell.as_deref()));
        if starts_with(&any, current) {
            found.push(any);
        }
        found
    })
}

/// The bash script expands our output unquoted, so a bare `*` turns into the
/// file names of the current directory. The other shells quote it themselves.
fn any_value(shell: Option<&OsStr>) -> &'static str {
    match shell.and_then(OsStr::to_str) {
        Some("bash") => "'*'",
        _ => "*",
    }
}

/// Whether a shell reads `value` as one plain word. Bash inserts a candidate
/// into the command line as it is, and names come from other people.
fn is_inert(value: &str) -> bool {
    !value.starts_with('-')
        && !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// How to name a peer on the command line: its hostname when that is safe to
/// insert, else its short id, which the commands accept too.
fn peer_value(hostname: Option<String>, short_id: &str) -> String {
    hostname
        .filter(|name| is_inert(name))
        .unwrap_or_else(|| short_id.to_string())
}

fn plain(values: impl IntoIterator<Item = String>) -> Rows {
    values
        .into_iter()
        .map(|value| (value, String::new()))
        .collect()
}

/// Candidates carrying a second column, which is what tells two offline peers
/// apart in the list a shell shows. Unsafe values are dropped, and control
/// characters in the description are escaped: fish splits candidates on them.
fn described<I>(current: &OsStr, values: I) -> Vec<CompletionCandidate>
where
    I: IntoIterator<Item = (String, String)>,
{
    values
        .into_iter()
        .filter(|(value, _)| is_inert(value))
        .map(|(value, help)| {
            let help = (!help.is_empty()).then(|| style::printable(&help).into_owned().into());
            CompletionCandidate::new(value).help(help)
        })
        .filter(|c| starts_with(c, current))
        .collect()
}

fn starts_with(candidate: &CompletionCandidate, current: &OsStr) -> bool {
    match (candidate.get_value().to_str(), current.to_str()) {
        (Some(value), Some(current)) => value.starts_with(current),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Installing the shell's side
// ---------------------------------------------------------------------------

/// The shells we can install for. Elvish and PowerShell can still be printed
/// with `ray completions <shell>`; neither has a directory to drop a file in
/// that its shell reads without being told to.
const INSTALLABLE: [Shell; 3] = [Shell::Bash, Shell::Zsh, Shell::Fish];

/// Whether this platform has directories every shell on the box already
/// searches, which is what the system-wide install writes into.
///
/// Windows does not. The three shells above are found through a package layout
/// (`/usr/share/...`) it has no counterpart to, and PowerShell, the shell that
/// is actually there, loads completions from a profile script rather than a
/// directory. Left unchecked, an elevated `ray up` re-rooted those POSIX paths
/// on the system drive: it created `\usr\share\bash-completion\completions` and
/// two more like it, wrote stubs no shell would ever read, and reported tab
/// completion as installed. So install nothing there, and let the per-user path
/// in [`user_path`] be the only target.
const HAS_SYSTEM_DIRS: bool = cfg!(unix);

/// Write the shell's side of this: a stub that calls back here.
pub(crate) fn registration(shell: Shell, out: &mut dyn Write) -> Result<()> {
    let name = shell.to_string();
    let shells = clap_complete::env::Shells::builtins();
    let Some(completer) = shells.completer(&name) else {
        anyhow::bail!("no completion support for {name}");
    };
    // The completer is plain `ray` on the PATH, not the path of the binary
    // writing this: `ray update` replaces that binary, and an installed script
    // naming a path it moved away from is a script that stops working.
    completer.write_registration(VAR, "ray", "ray", "ray", out)?;
    if shell == Shell::Zsh {
        out.write_all(ZSH_AUTOLOAD_SHIM.as_bytes())?;
    }
    Ok(())
}

/// zsh's registration is written to be sourced from `.zshrc`, where `compdef`
/// runs long before the first tab. We install onto `fpath` instead, where the
/// file is autoloaded *by* the first tab, and `compdef` there only takes effect
/// from the next one. So call what it just registered, read back out of
/// `_comps` rather than by naming a function that belongs to clap_complete.
/// The file has to work both ways, since sourcing it from `.zshrc` is the other
/// way people set this up. `CURRENT` is only set while a completion is running,
/// which is what tells the two apart: sourced, this does nothing and `compdef`
/// alone is enough.
const ZSH_AUTOLOAD_SHIM: &str = r#"
# Autoloaded from fpath, `compdef` above applies from the next completion
# onwards, so run what it registered rather than letting this tab come back
# empty. Sourced from .zshrc instead, there is no completion to answer and
# `CURRENT` is unset, so this stays out of the way.
if (( ${+CURRENT} )); then
  local _ray_completer=${_comps[ray]}
  if [[ -n $_ray_completer && $_ray_completer != $0 ]]; then
    $_ray_completer "$@"
  fi
fi
"#;

/// Where each shell looks for completions installed for every user on the box.
///
/// bash and fish agree across distributions, so those two are named outright.
/// zsh does not, and is asked instead: see [`zsh_system_dir`].
fn system_path(shell: Shell) -> Option<PathBuf> {
    system_path_under(&destdir(), shell)
}

/// `system_path` with the root spelled out, so the tests can point the whole
/// install at a temp directory without touching a process-wide env var.
fn system_path_under(root: &Path, shell: Shell) -> Option<PathBuf> {
    if !HAS_SYSTEM_DIRS {
        return None;
    }
    if shell == Shell::Zsh {
        return Some(under(root, &zsh_system_dir().join("_ray")));
    }
    let absolute = if cfg!(target_os = "macos") {
        match shell {
            Shell::Bash => "/usr/local/etc/bash_completion.d/ray",
            Shell::Fish => "/usr/local/share/fish/vendor_completions.d/ray.fish",
            _ => return None,
        }
    } else {
        match shell {
            Shell::Bash => "/usr/share/bash-completion/completions/ray",
            Shell::Fish => "/usr/share/fish/vendor_completions.d/ray.fish",
            _ => return None,
        }
    };
    Some(under(root, Path::new(absolute)))
}

/// Re-root an absolute path under a DESTDIR-style prefix.
fn under(root: &Path, absolute: &Path) -> PathBuf {
    root.join(absolute.strip_prefix("/").unwrap_or(absolute))
}

/// The directory names a zsh distribution uses for "completions from outside
/// zsh go here".
///
/// zsh's own `functions/Completion/...` tree is on `fpath` too and is
/// deliberately not in this list: a file written there lands inside zsh's own
/// installation, where a package upgrade owns it.
const ZSH_SITE_DIR_NAMES: [&str; 2] = ["site-functions", "vendor-completions"];

/// Where to write `_ray` when zsh cannot be asked, which is what the previous
/// hardcoded path was.
const ZSH_FALLBACK_DIR: &str = match cfg!(target_os = "macos") {
    true => "/usr/local/share/zsh/site-functions",
    false => "/usr/share/zsh/site-functions",
};

/// Ask zsh where it actually looks, because the answer differs by distribution.
///
/// Debian and Ubuntu build zsh with its site directory at
/// `/usr/local/share/zsh/site-functions` and hand packages
/// `/usr/share/zsh/vendor-completions`. Plain `/usr/share/zsh/site-functions`,
/// which Arch and Fedora do search, is on neither list there, so a file written
/// to it is never autoloaded: tab does nothing, and no step of the install can
/// tell, because writing the file succeeded. Guessing one path for every
/// distribution is what made that failure possible, so guess nothing and read
/// the real `fpath` off the zsh that is installed.
///
/// Falls back to [`ZSH_FALLBACK_DIR`] when there is no zsh to ask, which is the
/// case where nothing we choose can be checked anyway.
fn zsh_system_dir() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        zsh_default_fpath()
            .into_iter()
            .find(|dir| is_zsh_site_dir(dir))
            .unwrap_or_else(|| PathBuf::from(ZSH_FALLBACK_DIR))
    })
    .clone()
}

fn is_zsh_site_dir(dir: &Path) -> bool {
    dir.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| ZSH_SITE_DIR_NAMES.contains(&name))
}

/// zsh's `fpath` before any rc file has touched it.
///
/// `-f` skips `.zshenv` and `.zshrc`, so this is the search path every zsh on
/// the box starts with rather than one a single user has already extended.
/// Empty when zsh is not installed, or is too broken to answer.
fn zsh_default_fpath() -> Vec<PathBuf> {
    static FPATH: OnceLock<Vec<PathBuf>> = OnceLock::new();
    FPATH
        .get_or_init(|| {
            let Ok(out) = Command::new("zsh")
                .args(["-f", "-c", "print -rl -- $fpath"])
                .output()
            else {
                return Vec::new();
            };
            if !out.status.success() {
                return Vec::new();
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .clone()
}

/// Whether zsh searches the directory a stub was written to.
///
/// `None` when there is no zsh to ask, which is not the same answer as "no" and
/// must not be reported as one.
fn zsh_searches(dir: &Path) -> Option<bool> {
    let fpath = zsh_default_fpath();
    match fpath.is_empty() {
        true => None,
        false => Some(fpath.iter().any(|entry| entry == dir)),
    }
}

/// `_ray` files left in the site directories this install is not using.
///
/// An install that predates [`zsh_system_dir`] put the file somewhere zsh never
/// reads, and on Ubuntu that is exactly the box where completion has been
/// quietly dead. `ray update` and `sudo ray up` both come through the install,
/// so that is the moment to take the dead copy away.
fn stale_zsh_paths(root: &Path) -> Vec<PathBuf> {
    let chosen = zsh_system_dir();
    [
        "/usr/share/zsh/site-functions",
        "/usr/share/zsh/vendor-completions",
        "/usr/local/share/zsh/site-functions",
    ]
    .iter()
    .map(Path::new)
    .filter(|dir| *dir != chosen)
    .map(|dir| under(root, &dir.join("_ray")))
    .collect()
}

fn destdir() -> PathBuf {
    std::env::var_os(DESTDIR_VAR)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Where each shell looks for completions this user installed for themselves.
///
/// Deliberately not `dirs::data_dir()`: shells follow the XDG layout on macOS
/// too, where that would point at `~/Library/Application Support`.
fn user_path(shell: Shell) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let base = |var: &str, fallback: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(fallback))
    };
    let data = base("XDG_DATA_HOME", ".local/share");
    let config = base("XDG_CONFIG_HOME", ".config");
    Some(match shell {
        Shell::Bash => data.join("bash-completion/completions/ray"),
        Shell::Zsh => data.join("zsh/site-functions/_ray"),
        Shell::Fish => config.join("fish/completions/ray.fish"),
        Shell::Elvish => config.join("elvish/lib/ray.elv"),
        // PowerShell loads completions from a profile script, not a directory.
        _ => return None,
    })
}

/// Whether this process may write the system-wide completion directories.
///
/// Only consulted where there are such directories, so the Windows arm is there
/// to compile rather than to decide anything: [`HAS_SYSTEM_DIRS`] is false and
/// short-circuits ahead of every call. It answers the same question `ray up`
/// asks before touching the service, since an elevated Administrator is what
/// corresponds to root on a platform with no euid.
fn is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        rayfish::windows_identity::is_current_process_elevated_admin()
    }
}

/// Write one stub, or leave the file alone when it already says this.
///
/// Idempotent on purpose: every `sudo ray up` and every `ray update` comes
/// through here, and rewriting three identical files on each one would churn
/// mtimes for nothing. Returns whether anything changed.
fn write_stub(shell: Shell, path: &Path) -> Result<bool> {
    let mut script = Vec::new();
    registration(shell, &mut script)?;
    if std::fs::read(path).is_ok_and(|existing| existing == script) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("could not create {}", dir.display()))?;
    }
    std::fs::write(path, &script).with_context(|| format!("could not write {}", path.display()))?;
    Ok(true)
}

/// Install a stub for every shell, system-wide. Root only.
///
/// Every shell, not the one running: this is invoked under `sudo`, where
/// `$SHELL` is whatever the login shell of the invoking account happens to be
/// and every other account on the box wants completion too. Three small files
/// is cheaper than guessing wrong.
///
/// Returns the paths that actually changed, so a caller can stay quiet when
/// there was nothing to do.
pub(crate) fn install_system() -> Vec<PathBuf> {
    install_system_under(&destdir())
}

fn install_system_under(root: &Path) -> Vec<PathBuf> {
    if !HAS_SYSTEM_DIRS {
        return Vec::new();
    }
    remove_our_stubs(Shell::Zsh, &stale_zsh_paths(root));
    INSTALLABLE
        .iter()
        .filter_map(|&shell| {
            let path = system_path_under(root, shell)?;
            write_stub(shell, &path).ok()?.then_some(path)
        })
        .collect()
}

/// Unlink the given paths, but only where the file is one we wrote.
///
/// Content-checked rather than unlinked on sight: these are shared directories,
/// and a `_ray` somebody else put there is not ours to delete.
fn remove_our_stubs(shell: Shell, paths: &[PathBuf]) {
    let mut ours = Vec::new();
    if registration(shell, &mut ours).is_err() {
        return;
    }
    for path in paths {
        if std::fs::read(path).is_ok_and(|existing| existing == ours) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Remove the stubs `install_system` wrote. Best-effort, like the install.
pub(crate) fn uninstall_system() {
    uninstall_system_under(&destdir());
}

fn uninstall_system_under(root: &Path) {
    if !HAS_SYSTEM_DIRS {
        return;
    }
    for shell in INSTALLABLE {
        if let Some(path) = system_path_under(root, shell) {
            let _ = std::fs::remove_file(path);
        }
    }
    // An uninstall on a box whose install predates `zsh_system_dir` still has
    // to take that copy with it.
    remove_our_stubs(Shell::Zsh, &stale_zsh_paths(root));
}

/// Install completions as part of installing the service.
///
/// Best-effort and quiet, in the shape `grant_operator_to_invoking_user` already
/// has in the same function: nobody ran `sudo ray up` to get tab completion, so
/// a read-only `/usr` or a distro with no `bash-completion` must not turn a
/// working service install into a failure.
pub(crate) fn install_with_service() {
    if !HAS_SYSTEM_DIRS || !is_root() {
        return;
    }
    let written = install_system();
    if !written.is_empty() {
        println!("tab completion installed — open a new shell to pick it up");
    }
}

/// `ray completions`: print the stub, or write it where the shell will find it.
pub(crate) fn cmd_completions(shell: Option<Shell>, install: bool) -> Result<()> {
    if !install {
        let Some(shell) = shell.or_else(Shell::from_env) else {
            anyhow::bail!("could not tell which shell you use; name it: ray completions zsh");
        };
        return registration(shell, &mut std::io::stdout());
    }

    // Root and no shell named: every shell, system-wide, where they are found
    // without anyone editing an rc file. Skipped where there is no such
    // directory, so that this does not report an install it did not do.
    if HAS_SYSTEM_DIRS && is_root() && shell.is_none() {
        let written = install_system();
        if written.is_empty() {
            println!("tab completion is already installed and up to date");
        }
        for path in written {
            println!("wrote {}", path.display());
        }
        println!("open a new shell to pick it up");
        return Ok(());
    }

    let Some(shell) = shell.or_else(Shell::from_env) else {
        anyhow::bail!("could not tell which shell you use; name it: ray completions zsh --install");
    };

    // A named shell under root still means system-wide: that is where root can
    // write, and where the file is found without configuration.
    let path = match HAS_SYSTEM_DIRS && is_root() {
        true => system_path(shell),
        false => user_path(shell),
    };
    let Some(path) = path else {
        anyhow::bail!(
            "no install path known for {shell}; print it and place it yourself: \
             ray completions {shell}"
        );
    };
    write_stub(shell, &path)?;
    println!("wrote {}", path.display());

    // zsh reads completions off `fpath` and nowhere else, and no zsh ships an
    // `fpath` entry under a user's home. Rather than leave that to be found by
    // pressing tab and getting nothing, ask zsh directly and say so.
    if shell == Shell::Zsh {
        let dir = path.parent().unwrap_or(&path);
        if zsh_searches(dir) == Some(false) {
            println!(
                "\nzsh does not search {}, so this file will not be picked up on its own.\n\
                 Add to ~/.zshrc:\n\n  fpath=({} $fpath)\n  autoload -Uz compinit && compinit\n",
                dir.display(),
                dir.display()
            );
        }
    }
    if HAS_SYSTEM_DIRS && !is_root() && !rayfish::update::running_in_macos_app_bundle() {
        println!(
            "`{}` installs for every shell and every user.",
            sudo_ray("completions --install")
        );
    }
    println!(
        "the script asks `ray` for network and peer names as you type, so it needs ray on your PATH"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_zsh_script_completes_on_the_first_tab() {
        let mut written = Vec::new();
        registration(Shell::Zsh, &mut written).unwrap();
        let script = String::from_utf8(written).unwrap();
        assert!(script.starts_with("#compdef ray"));
        assert!(script.contains(VAR));
        // The shim, without which the first tab after a shell starts is eaten.
        assert!(script.contains("_comps[ray]"));
        // Guarded, so sourcing the file from .zshrc does not run it as though a
        // completion were in progress.
        assert!(script.contains("${+CURRENT}"));
    }

    #[test]
    fn every_installable_shell_gets_a_script_that_asks_the_binary() {
        for shell in INSTALLABLE {
            let mut written = Vec::new();
            registration(shell, &mut written).unwrap();
            let script = String::from_utf8(written).unwrap();
            assert!(script.contains(VAR), "{shell}: {script}");
            assert!(script.contains("ray"), "{shell}: {script}");
        }
    }

    #[test]
    fn the_stub_names_ray_on_the_path_not_this_binary() {
        // An absolute path here would break on the next `ray update`, which
        // moves the binary out from under whatever the script points at.
        let mut written = Vec::new();
        registration(Shell::Bash, &mut written).unwrap();
        let script = String::from_utf8(written).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert!(!script.contains(&*exe.to_string_lossy()));
    }

    /// The convention `settings_values` reads, checked against the keys the
    /// registry actually defines rather than against invented strings.
    #[test]
    fn a_keys_domain_is_read_off_its_help_only_when_it_is_a_fixed_set() {
        let domain = |name: &str| {
            let key = NodeKey::all()
                .find(|k| k.name() == name)
                .unwrap_or_else(|| panic!("no such key: {name}"));
            domain_of(key.help())
        };
        assert_eq!(domain("mdns"), ["on", "off"]);
        assert_eq!(domain("firewall.default-in"), ["allow", "deny"]);
        assert_eq!(domain("quic-engine"), ["standalone", "fq-codel"]);
        assert_eq!(domain("tcp-congestion"), ["system", "bbr"]);
        assert_eq!(domain("mesh-offload"), ["on", "off"]);
        assert_eq!(domain("inbound"), ["anyone", "known", "none"]);

        // Free-form values: a trailing parenthesis that is prose, not a domain.
        assert!(domain("relay").is_empty());
        assert!(domain("dns-upstreams").is_empty());
        assert!(domain("download-dir").is_empty());
        assert!(domain("download-user").is_empty());
        assert!(domain("blocked").is_empty());

        // Nothing to read at all.
        assert!(domain_of("no parenthesis here").is_empty());
        assert!(domain_of("a single word (on)").is_empty());
    }

    /// Every argument whose value is copied out of a listing the command just
    /// above it printed carries a completer.
    ///
    /// These are the ids nobody should be retyping (`ray requests <net> accept
    /// a1b2c3d4e5`), and an argument that is a bare `String` in the clap model
    /// looks no different from one that is free-form, so the gap is invisible
    /// until someone presses tab. Named per page rather than derived, because
    /// what makes an argument completable is where its value came from, which
    /// is not something the model records.
    #[test]
    fn every_id_read_off_a_listing_has_a_completer() {
        let expected: [(&[&str], &str); 10] = [
            (&["requests", "accept"], "id"),
            (&["requests", "deny"], "id"),
            (&["accept"], "id"),
            (&["deny"], "id"),
            (&["connect", "approve"], "id"),
            (&["invite", "revoke"], "id"),
            (&["files", "accept"], "id"),
            (&["files", "reject"], "id"),
            (&["files", "cancel"], "id"),
            (&["firewall", "remove"], "index"),
        ];
        for (path, name) in expected {
            let mut command = Cli::command();
            command.build();
            let mut at = &command;
            for step in path {
                at = at
                    .get_subcommands()
                    .find(|sub| sub.get_name() == *step)
                    .unwrap_or_else(|| panic!("no such command: ray {}", path.join(" ")));
            }
            let arg = at
                .get_arguments()
                .find(|arg| arg.get_id() == name)
                .unwrap_or_else(|| panic!("ray {} has no <{name}>", path.join(" ")));
            assert!(
                arg.get::<ArgValueCompleter>().is_some(),
                "ray {} <{name}> completes nothing",
                path.join(" ")
            );
        }
    }

    /// The guard on the system-wide install, from both sides: a platform with
    /// those directories writes a stub for every shell, and one without writes
    /// nothing at all. Windows is the second, and gets the whole assertion
    /// rather than a skip, because the bug being kept out is silent. The POSIX
    /// paths re-rooted cleanly there, so the install reported success while
    /// leaving `\usr\share\bash-completion\completions\ray` on the system drive
    /// for a shell that would never look.
    #[test]
    fn a_system_install_writes_only_where_a_shell_would_read_it() {
        let root = tempfile::tempdir().expect("tempdir");
        let written = install_system_under(root.path());
        assert_eq!(!written.is_empty(), HAS_SYSTEM_DIRS, "{written:?}");
        for shell in INSTALLABLE {
            assert_eq!(system_path(shell).is_some(), HAS_SYSTEM_DIRS, "{shell}");
        }
    }

    /// zsh's own function tree is on `fpath` too, and is not somewhere to write.
    #[test]
    fn zsh_s_own_function_tree_is_not_a_place_to_install() {
        assert!(!is_zsh_site_dir(Path::new(
            "/usr/share/zsh/functions/Completion/Unix"
        )));
        assert!(!is_zsh_site_dir(Path::new(
            "/usr/share/zsh/vendor-functions"
        )));
        assert!(is_zsh_site_dir(Path::new("/usr/share/zsh/site-functions")));
        assert!(is_zsh_site_dir(Path::new(
            "/usr/share/zsh/vendor-completions"
        )));
    }
}

/// What the system-wide install does once it has somewhere to install to, which
/// is a POSIX package layout and nowhere else. Every path here is absolute in
/// the way only a POSIX host reads as absolute: on Windows `Path::is_absolute`
/// wants a drive letter or a UNC share, so `/usr/share/...` is a relative path
/// and there is no equivalent for these three shells to rewrite it to. The
/// platform side of it is asserted in
/// [`tests::a_system_install_writes_only_where_a_shell_would_read_it`], which
/// runs everywhere.
#[cfg(all(test, unix))]
mod system_install_tests {
    use super::*;

    /// The bug this detection exists for: on Debian and Ubuntu,
    /// `/usr/share/zsh/site-functions` is on no zsh's `fpath`, so the stub that
    /// was written there was never autoloaded and tab completion did nothing.
    #[test]
    fn the_zsh_directory_is_one_zsh_actually_searches() {
        let dir = zsh_system_dir();
        assert!(dir.is_absolute(), "{}", dir.display());
        assert!(is_zsh_site_dir(&dir), "{}", dir.display());

        // Only assertable where there is a zsh to ask; CI images without one
        // take the fallback, which is what the previous code always did.
        if let Some(searched) = zsh_searches(&dir) {
            assert!(searched, "zsh does not search {}", dir.display());
        }
    }

    /// A stub left in the directory an older install chose is a file zsh never
    /// reads, so installing has to take it away rather than add a second copy.
    #[test]
    fn installing_clears_a_stub_an_older_install_left_somewhere_zsh_ignores() {
        let root = tempfile::tempdir().expect("tempdir");
        let stale = stale_zsh_paths(root.path());
        assert!(!stale.is_empty());
        for path in &stale {
            assert_ne!(
                Some(path),
                system_path_under(root.path(), Shell::Zsh).as_ref()
            );
            write_stub(Shell::Zsh, path).expect("seed a stale stub");
        }

        install_system_under(root.path());
        for path in &stale {
            assert!(!path.exists(), "left behind: {}", path.display());
        }
        assert!(
            system_path_under(root.path(), Shell::Zsh)
                .expect("zsh path")
                .is_file()
        );
    }

    /// Shared directories: a `_ray` this install did not write is not ours.
    #[test]
    fn a_foreign_file_in_a_stale_directory_is_left_alone() {
        let root = tempfile::tempdir().expect("tempdir");
        let victim = stale_zsh_paths(root.path()).remove(0);
        std::fs::create_dir_all(victim.parent().expect("parent")).expect("mkdir");
        std::fs::write(&victim, b"# somebody else's completion\n").expect("write");

        install_system_under(root.path());
        assert!(victim.is_file(), "deleted: {}", victim.display());
    }

    #[test]
    fn every_installable_shell_has_a_system_path() {
        for shell in INSTALLABLE {
            let path = system_path(shell).unwrap_or_else(|| panic!("no system path for {shell}"));
            assert!(path.is_absolute(), "{shell}: {}", path.display());
        }
    }

    #[test]
    fn installing_creates_the_directories_and_uninstalling_takes_the_files_back_out() {
        let root = tempfile::tempdir().expect("tempdir");
        let written = install_system_under(root.path());
        assert_eq!(written.len(), INSTALLABLE.len(), "{written:?}");
        for path in &written {
            assert!(path.is_file(), "{}", path.display());
        }

        // Second time round there is nothing to do: `sudo ray up` and every
        // `ray update` come through here, and each one must not rewrite three
        // identical files.
        assert!(install_system_under(root.path()).is_empty());

        uninstall_system_under(root.path());
        for path in &written {
            assert!(!path.exists(), "left behind: {}", path.display());
        }
    }
}

#[cfg(test)]
mod inert_value_tests {
    use super::*;

    const HOSTILE: &str = "$(x)";

    fn values(rows: Vec<(String, String)>) -> Vec<String> {
        described(OsStr::new(""), rows)
            .iter()
            .map(|c| c.get_value().to_string_lossy().into_owned())
            .collect()
    }

    fn request(hostname: &str) -> ipc::PendingRequestInfo {
        ipc::PendingRequestInfo {
            short_id: "a1b2c3d4e5".to_string(),
            hostname: Some(hostname.to_string()),
            waiting_secs: 1,
        }
    }

    /// Connect requests and join requests share these rows.
    #[test]
    fn a_hostile_request_hostname_completes_as_the_short_id() {
        assert_eq!(values(request_rows(vec![request(HOSTILE)])), ["a1b2c3d4e5"]);
        assert_eq!(values(request_rows(vec![request("laptop")])), ["laptop"]);
    }

    #[test]
    fn a_hostile_roster_hostname_completes_as_the_short_id() {
        let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
        let network: NetworkStatus = serde_json::from_value(serde_json::json!({
            "name": "home",
            "role": "Member",
            "network_key": null,
            "my_ipv6": "200::1",
            "member_count": 1,
            "my_hostname": null,
            "peers": [{
                "endpoint_id": id,
                "ipv6": "200::2",
                "hostname": HOSTILE,
                "user_identity": null,
                "connection": null,
            }],
        }))
        .unwrap();
        let rows = peer_rows(&[network], None, PeerFilter::Any);
        assert_eq!(values(rows), [id.fmt_short().to_string()]);
    }

    #[test]
    fn the_any_wildcard_is_quoted_for_bash_only() {
        assert_eq!(any_value(Some(OsStr::new("bash"))), "'*'");
        assert_eq!(any_value(Some(OsStr::new("fish"))), "*");
    }

    #[test]
    fn unsafe_values_are_dropped_and_descriptions_stay_on_one_line() {
        let found = described(
            OsStr::new(""),
            [
                ("a;b".to_string(), String::new()),
                ("-rf".to_string(), String::new()),
                ("*".to_string(), String::new()),
                ("7".to_string(), "bad\nname\x1b".to_string()),
            ],
        );
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].get_help().unwrap().to_string(),
            "bad\\x0aname\\x1b"
        );
    }
}
