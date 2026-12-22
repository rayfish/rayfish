//! CLI status & diagnostics output plus shared presentation helpers
//! (`table`, `print_error`, …): status, down, report, set-hostname.

use std::collections::HashMap;

use iroh::EndpointId;

use crate::*;

/// A managed machine's state, colored by liveness.
fn managed_machine_state(state: ipc::ManagedMachineState) -> String {
    let value = <&str>::from(state);
    match state {
        ipc::ManagedMachineState::Online => style::green(value),
        ipc::ManagedMachineState::Offline | ipc::ManagedMachineState::Unknown => {
            style::faint(value)
        }
        ipc::ManagedMachineState::Unauthorized => style::red(value),
    }
}

/// Human-readable byte size (GiB/MiB/KiB/B) for traffic and transfer counters.
pub(crate) fn format_bytes(b: u64) -> String {
    bytesize::ByteSize(b).to_string()
}

/// Render a styled error block to stderr:
/// ```text
///   ✗ <title>
///     <detail>
///     hint  <hint>
/// ```
/// When `hint` is `None`, a hint is inferred from common daemon error strings.
pub(crate) fn print_error(title: &str, detail: &str, hint: Option<&str>) {
    eprintln!("  {} {}", style::cross(), style::bold(title));
    if !detail.is_empty() {
        eprintln!("    {}", style::value(&style::printable_lines(detail)));
    }
    let hint = hint.map(str::to_string).or_else(|| infer_hint(detail));
    if let Some(h) = hint {
        eprintln!("    {}  {}", style::label("hint"), style::faint(&h));
    }
}

/// [`print_error`] for a daemon-side `IpcMessage::Error`, which ends the command
/// non-zero.
///
/// The daemon rejecting a request is a failed command, and a CLI that says so on
/// stderr alone is one no script can check: `ray join` on a spent invite, or
/// `ray exit-node use` on a gateway that cannot carry IPv6, printed the reason
/// and exited 0 exactly like a success. Returns `!`, so it drops into a match arm
/// of any type.
pub(crate) fn fail_with(title: &str, detail: &str) -> ! {
    print_error(title, detail, None);
    std::process::exit(1);
}

/// [`fail_with`] for a reply the command does not know how to read.
///
/// Reaching this arm means the CLI and the daemon disagree about the protocol,
/// and IPC has no version negotiation to catch it: the binary is swapped before
/// the service restarts, so the window is routine rather than exotic. Printing to
/// stderr and returning 0 told the caller the command worked, which is the same
/// failure [`fail_with`] exists to stop, one match arm over.
pub(crate) fn fail_unexpected(reply: &impl std::fmt::Debug) -> ! {
    let hint = if rayfish::update::running_in_macos_app_bundle() {
        "the CLI and the Rayfish app are probably different versions; restart Rayfish or update the app"
            .to_string()
    } else {
        format!(
            "the CLI and the daemon are probably different versions: {}",
            sudo_ray("restart")
        )
    };
    print_error(
        "unexpected reply from the daemon",
        &unexpected_detail(reply),
        Some(&hint),
    );
    std::process::exit(1);
}

/// [`fail_with`] for a daemon `Error` reply, [`fail_unexpected`] for anything else.
pub(crate) fn fail_reply(title: &str, reply: ipc::IpcMessage) -> ! {
    match reply {
        ipc::IpcMessage::Error { message } => fail_with(title, &message),
        other => fail_unexpected(&other),
    }
}

/// A daemon `Ok` message: `{"message": ...}` under `--json`, a plain line (or
/// a checked line) otherwise.
#[derive(serde::Serialize)]
pub(crate) struct MessageOutput<'a> {
    message: &'a str,
    #[serde(skip)]
    checked: bool,
}

impl DisplayOut for MessageOutput<'_> {
    fn print_human(&self) {
        // Daemon messages quote peer-supplied names (files, hosts).
        let message = style::printable_lines(self.message);
        if self.checked {
            println!("  {} {}", style::check(), style::value(&message));
        } else {
            println!("{message}");
        }
    }
}

/// Print a daemon `Ok` message as a plain line, or as JSON under `--json`.
pub(crate) fn print_message(message: &str) -> Result<()> {
    printout(&MessageOutput {
        message,
        checked: false,
    })
}

/// A network joined on the spot: `{"network": ..., "ipv6": ...}` under `--json`.
#[derive(serde::Serialize)]
pub(crate) struct JoinedOutput<'a> {
    pub(crate) network: &'a str,
    pub(crate) ipv6: std::net::Ipv6Addr,
    /// A direct connection, not a network the user chose to join.
    #[serde(skip)]
    pub(crate) direct: bool,
}

impl DisplayOut for JoinedOutput<'_> {
    fn print_human(&self) {
        let network = style::value(self.network);
        let ipv6 = style::faint(&self.ipv6.to_string());
        match self.direct {
            true => println!(
                "  {} connected — direct network {network} ({ipv6})",
                style::green("✓"),
            ),
            false => println!("  {} joined {network} ({ipv6})", style::green("✓")),
        }
    }
}

/// [`print_message`] with a check mark in front of the human form.
pub(crate) fn print_checked_message(message: &str) -> Result<()> {
    printout(&MessageOutput {
        message,
        checked: true,
    })
}

/// Print the message of a daemon `Ok` reply, ending the command through
/// [`fail_with`] or [`fail_unexpected`] for anything else.
pub(crate) fn print_ok_reply(response: ipc::IpcMessage) -> Result<()> {
    match response {
        ipc::IpcMessage::Ok { message } => print_message(&message),
        other => fail_reply("error", other),
    }
}

/// The same complaint as [`fail_unexpected`] as a string, for the two callers
/// that must not exit: they sit in loops written to attempt every item, so
/// ending the process would abandon the rest of the work the user asked for.
pub(crate) fn unexpected_detail(reply: &impl std::fmt::Debug) -> String {
    format!(
        "unexpected reply from the daemon: {reply:?}\n    \
         the CLI and the daemon are probably different versions"
    )
}

/// Map a daemon error message to an actionable hint, best-effort.
pub(crate) fn infer_hint(message: &str) -> Option<String> {
    let m = message.to_lowercase();
    if m.contains("daemon") && (m.contains("not running") || m.contains("connect")) {
        if rayfish::update::running_in_macos_app_bundle() {
            Some("open the Rayfish app and connect the VPN".into())
        } else {
            Some(format!("start the service: {}", sudo_ray("up")))
        }
    } else if m.contains("expired") || m.contains("invite") {
        Some("ask the coordinator for a fresh code: ray invite <net>".into())
    } else if m.contains("root") || m.contains("permission") || m.contains("operator") {
        if rayfish::update::running_in_macos_app_bundle() {
            Some("open the Rayfish app as this user and reconnect the VPN".into())
        } else {
            Some(format!(
                "run with sudo, or `{}` once",
                sudo_ray("set-operator <you>")
            ))
        }
    } else if m.contains("hostname") && m.contains("collision") {
        Some("pick another name: --hostname <name>".into())
    } else {
        None
    }
}

/// Render a "next steps" footer: an aligned list of suggested commands.
/// ```text
///     next  ray status   see who's online
///           ray up       activate the VPN
/// ```
pub(crate) fn print_next(steps: &[(&str, &str)]) {
    let rows: Vec<Vec<layout::Cell>> = steps
        .iter()
        .enumerate()
        .map(|(i, (cmd, blurb))| {
            let label = if i == 0 { "next" } else { "" };
            vec![
                layout::Cell::new(label, style::label(label)),
                layout::Cell::new(*cmd, style::rose(cmd)),
                layout::Cell::new(*blurb, style::faint(blurb)),
            ]
        })
        .collect();
    print!("{}", indent(&layout::columns(&rows, 2), 4));
}

/// Standard borderless table: a faint header row over `rows`, aligned via
/// [`layout::columns`] and indented `pad` spaces. Headers are styled here (so
/// `layout` stays presentation-free) and every list command shares this shape.
pub(crate) fn table(headers: &[&str], rows: Vec<Vec<layout::Cell>>, pad: usize) -> String {
    let header: Vec<layout::Cell> = headers
        .iter()
        .map(|h| layout::Cell::new(*h, style::faint(h)))
        .collect();
    let mut all = Vec::with_capacity(rows.len() + 1);
    all.push(header);
    all.extend(rows);
    indent(&layout::columns(&all, 2), pad)
}

/// Prefix every line of `block` with `indent` spaces (for nested table output).
pub(crate) fn indent(block: &str, indent: usize) -> String {
    let pad = " ".repeat(indent);
    block
        .lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Naively pluralize `noun` for a count (append `s` unless `n == 1`). The count
/// itself is shown separately, so this returns just the noun. Good enough for
/// the status pending summary's nouns.
pub(crate) fn pluralize(n: usize, noun: &str) -> String {
    if n == 1 {
        noun.to_string()
    } else {
        format!("{noun}s")
    }
}

/// Did the connection fail because this account may not have it, rather than
/// because there was nothing to connect to?
///
/// Both platforms let any local user reach the daemon (`chmod 0666` on the Unix
/// socket, an Authenticated Users ACE on the Windows pipe), so this is not the
/// everyday case for either. It still happens: a Windows service still running
/// an older build hands out a pipe whose DACL names only LocalSystem, the
/// Administrators group and the operator, and refuses everyone else at `open()`.
fn connect_was_refused(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
}

fn print_not_authorized() {
    println!();
    println!(
        "  {}",
        style::red("✗ not authorized to query the rayfish service")
    );
    #[cfg(windows)]
    println!(
        "  {}",
        style::faint("grant access from an Administrator terminal with: ray set-operator <user>")
    );
    #[cfg(unix)]
    {
        let hint = if rayfish::update::running_in_macos_app_bundle() {
            "open the Rayfish app as this user and reconnect the VPN".to_string()
        } else {
            format!("grant access with: {}", sudo_ray("set-operator <user>"))
        };
        println!("  {}", style::faint(&hint));
    }
    println!();
}

#[derive(serde::Serialize)]
struct StatusLanPeer<'a> {
    endpoint_id: String,
    short_id: &'a str,
    addrs: &'a [String],
    last_seen_secs: u64,
}

#[derive(serde::Serialize)]
struct StatusTraffic {
    packets_rx: u64,
    packets_tx: u64,
    bytes_rx: u64,
    bytes_tx: u64,
}

#[derive(serde::Serialize)]
struct StatusPending {
    files: usize,
    connects: usize,
}

#[derive(serde::Serialize)]
struct StatusJson<'a> {
    rootless: bool,
    endpoint: String,
    mdns: bool,
    lan_peers: Vec<StatusLanPeer<'a>>,
    auto_update: bool,
    active: bool,
    identity: Option<String>,
    daemon_version: &'a str,
    networks: &'a [ipc::NetworkStatus],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    network_groups: Vec<ipc::NetworkGroup>,
    inactive_networks: &'a [ipc::InactiveNetwork],
    pending_networks: &'a [String],
    connection_errors: &'a [ipc::ConnectionErrorInfo],
    controllers: &'a [ipc::ControllerInfo],
    traffic: StatusTraffic,
    pending: StatusPending,
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_machines: Option<&'a [ipc::ManagedMachineInfo]>,
}

#[derive(serde::Serialize)]
#[serde(transparent)]
struct StatusOutput<'a> {
    json: StatusJson<'a>,
    #[serde(skip)]
    endpoint_id: &'a EndpointId,
    #[serde(skip)]
    nearby: &'a [ipc::LanPeerInfo],
    #[serde(skip)]
    machines: &'a [ipc::ManagedMachineInfo],
    #[serde(skip)]
    show_machines: bool,
    #[serde(skip)]
    with_ips: bool,
}

impl DisplayOut for StatusOutput<'_> {
    fn print_human(&self) {
        let json = &self.json;
        if json.rootless {
            println!("Rootless userspace instance");
        }
        let networks = json.networks;
        let with_ips = self.with_ips;
        // Header: rayfish ● up    mDNS on    endpoint k7f2…9qx4
        let state = if json.active {
            format!("{} {}", style::dot_online(), style::value("up"))
        } else {
            format!("{} {}", style::dot_offline(), style::faint("standby"))
        };
        let mdns = if json.mdns {
            format!("{} {}", style::label("mDNS"), style::green("on"))
        } else {
            format!("{} {}", style::label("mDNS"), style::faint("off"))
        };
        // Only surface auto-update in the header when it is on (opt-in), so the
        // default line stays uncluttered.
        let auto = if json.auto_update {
            format!(
                "      {} {}",
                style::label("auto-update"),
                style::green("on")
            )
        } else {
            String::new()
        };
        println!();
        println!(
            "  {}  {}      {}{}      {} {}",
            style::bold("rayfish"),
            state,
            mdns,
            auto,
            style::label("endpoint"),
            style::value(&self.endpoint_id.fmt_short().to_string()),
        );
        if !json.active {
            println!("  {}", style::faint("run `ray up` to activate"));
        }
        if let Some(identity) = json.identity.as_deref() {
            println!("  {} {}", style::label("identity"), style::rose(identity));
        }

        let group_header = |label: String, count: usize| {
            println!();
            println!(
                "  {}  {}",
                label,
                style::faint(&format!("{count} {}", pluralize(count, "network")))
            );
        };
        if networks.is_empty() && json.network_groups.is_empty() {
            println!();
            println!("  {}", style::faint("no active networks"));
        } else if json.network_groups.is_empty() {
            for net in networks {
                print_network(net, with_ips);
            }
        } else {
            for group in &json.network_groups {
                let members: Vec<&ipc::NetworkStatus> = networks
                    .iter()
                    .filter(|n| {
                        n.group
                            .as_deref()
                            .is_some_and(|g| g.eq_ignore_ascii_case(&group.name))
                    })
                    .collect();
                group_header(style::rose(&format!("[{}]", group.name)), members.len());
                if members.is_empty() {
                    println!("    {}", style::faint("(empty)"));
                } else {
                    for net in members {
                        print_network(net, with_ips);
                    }
                }
            }
            let ungrouped: Vec<&ipc::NetworkStatus> =
                networks.iter().filter(|n| n.group.is_none()).collect();
            if !ungrouped.is_empty() {
                group_header(style::faint("[Ungrouped]"), ungrouped.len());
                for net in ungrouped {
                    print_network(net, with_ips);
                }
            }
        }

        // Saved networks the daemon never registered. The list comes from the
        // daemon: reading config here resolves the *calling user's* config
        // directory, which is empty (and gets created) wherever the daemon's
        // is root-owned, so every failed restore rendered as no mention at all.
        for net in json.inactive_networks {
            println!();
            print!("{}", inactive_network_block(net, with_ips));
        }

        for network in json.pending_networks {
            println!(
                "\n  {}  {}",
                style::rose(network),
                style::faint("awaiting approval")
            );
        }

        for error in json.connection_errors {
            println!(
                "\n  {}: {}",
                style::value(&error.peer.fmt_short().to_string()),
                style::red(&style::printable(&error.message))
            );
        }

        print_nearby(self.nearby, with_ips);

        if !json.controllers.is_empty() {
            println!();
            println!("  {}", style::faint("controlled by:"));
            for controller in json.controllers {
                let short_id = controller.identity.fmt_short().to_string();
                println!(
                    "    {}  {}",
                    style::rose(&short_id),
                    style::faint(&controller.identity.to_string())
                );
            }
        }

        if self.show_machines && !self.machines.is_empty() {
            println!();
            println!("  {}", style::faint("managed machines:"));
            for machine in self.machines {
                let short_id = machine.identity.fmt_short().to_string();
                let state = managed_machine_state(machine.state);
                println!(
                    "    {}  {}  {}",
                    style::value(machine.hostname.as_ref()),
                    style::rose(&short_id),
                    state
                );
            }
        }

        print_pending_summary(networks, json.pending.files, json.pending.connects);

        // Daemon/CLI version skew: after a self-update the CLI binary is new
        // but the long-running daemon may still be the old one (e.g. its
        // restart failed). Empty `daemon_version` means the daemon predates
        // this field: say nothing rather than guess.
        let cli_version = env!("CARGO_PKG_VERSION");
        let daemon_version = json.daemon_version;
        if !daemon_version.is_empty() && daemon_version != cli_version {
            println!();
            println!(
                "  {} daemon is v{} but CLI is v{}",
                style::red("!"),
                daemon_version,
                cli_version,
            );
            let hint = if rayfish::update::running_in_macos_app_bundle() {
                "restart Rayfish or update the app so the CLI and app match".to_string()
            } else {
                format!(
                    "run `{}` to restart the daemon onto the new binary",
                    sudo_ray("update")
                )
            };
            println!("  {}", style::faint(&hint));
        }
        println!();
    }
}

pub(crate) async fn ipc_status(show_machines: bool, with_ips: bool) -> Result<()> {
    let connected = match connect_daemon().await {
        Ok(stream) => Some(stream),
        // Being refused is not the same as nothing being there, and reporting a
        // running daemon as down sends the reader after the wrong problem. The
        // IPC layer already tells the two apart, so keep its answer rather than
        // flattening every failure into one message.
        // JSON callers get no styled fallback: the error goes to stderr and the
        // command exits non-zero, as every other `--json` command does.
        // The IPC error already says it was not authorized.
        Err(error) if json_enabled() => return Err(error),
        Err(error) if connect_was_refused(&error) => {
            print_not_authorized();
            return Ok(());
        }
        Err(_) => None,
    };
    let Some(mut stream) = connected else {
        // Daemon not running, so its config is all there is to show. Read-only:
        // `config::load` would create the directory it resolves, and this process
        // is not the daemon.
        let app_config = config::load_for_read()?;
        println!();
        println!("  {}", style::red("✗ daemon not running"));
        if rayfish::update::running_in_macos_app_bundle() {
            println!(
                "  {}",
                style::faint("open the Rayfish app and connect the VPN")
            );
        }
        if app_config.networks.is_empty() {
            println!("  {}", style::faint("no saved networks"));
            println!();
            return Ok(());
        }
        println!("  {}", style::faint("saved networks:"));
        for net in &app_config.networks {
            // No address here: it derives from our identity, which this path
            // deliberately does not load (the daemon is down and the config is
            // all we have). The name and member count are what the listing is
            // for; `ray status --with-ips` with the daemon up prints the address.
            let mode = net
                .network_secret_key
                .as_ref()
                .map(|_| mode_label(Some(net.group_mode)))
                .unwrap_or("mode unknown");
            println!(
                "    {}  {}  {}",
                style::value(&net.name),
                style::marker(mode),
                style::faint(&format!("{} members", net.members.len()))
            );
        }
        println!();
        return Ok(());
    };

    ipc::send(&mut stream, ipc::IpcMessage::Status).await?;
    let resp = ipc::recv(&mut stream).await?;
    match resp {
        ipc::IpcMessage::StatusResponse(ipc::NodeStatus {
            endpoint_id,
            mdns_enabled,
            auto_update,
            active,
            identity,
            daemon_version,
            networks,
            packets_rx,
            packets_tx,
            bytes_rx,
            bytes_tx,
            pending_files,
            pending_connects,
            inactive_networks,
            pending_networks,
            connection_errors,
            lan_peers,
            network_groups,
            ..
        }) => {
            let (controllers, managed_machines) = ipc_management_overview(show_machines).await;
            let output = StatusOutput {
                json: StatusJson {
                    rootless: rayfish::instance::is_rootless(),
                    endpoint: endpoint_id.to_string(),
                    mdns: mdns_enabled,
                    lan_peers: lan_peers
                        .iter()
                        .map(|peer| StatusLanPeer {
                            endpoint_id: peer.endpoint_id.to_string(),
                            short_id: &peer.short_id,
                            addrs: &peer.addrs,
                            last_seen_secs: peer.last_seen_secs,
                        })
                        .collect(),
                    auto_update,
                    active,
                    identity: identity.map(|id| id.to_string()),
                    daemon_version: &daemon_version,
                    networks: &networks,
                    network_groups,
                    inactive_networks: &inactive_networks,
                    pending_networks: &pending_networks,
                    connection_errors: &connection_errors,
                    controllers: &controllers,
                    traffic: StatusTraffic {
                        packets_rx,
                        packets_tx,
                        bytes_rx,
                        bytes_tx,
                    },
                    pending: StatusPending {
                        files: pending_files,
                        connects: pending_connects,
                    },
                    managed_machines: show_machines.then_some(managed_machines.as_slice()),
                },
                endpoint_id: &endpoint_id,
                nearby: &lan_peers,
                machines: &managed_machines,
                show_machines,
                with_ips,
            };
            printout(&output)?;
        }
        other => fail_reply("status failed", other),
    }
    Ok(())
}

/// How many LAN neighbours `ray status` lists before deferring to `ray mdns
/// scan`. A busy office LAN shouldn't push your networks off the screen.
const NEARBY_SHOWN: usize = 5;

/// Render the "nearby" block: rayfish nodes seen on this LAN that we are not
/// already on a network with. Prints nothing when there are none, so the common
/// case (no strangers around) leaves status exactly as it was.
fn print_nearby(peers: &[ipc::LanPeerInfo], with_ips: bool) {
    if peers.is_empty() {
        return;
    }
    println!();
    println!(
        "  {}  {}",
        style::bold("nearby"),
        style::faint("(on this LAN, not connected)")
    );
    print!("{}", nearby_table(peers, with_ips));
    if peers.len() > NEARBY_SHOWN {
        println!(
            "    {}",
            style::faint(&format!(
                "and {} more — see them with: ray mdns scan",
                peers.len() - NEARBY_SHOWN
            ))
        );
    }
    println!(
        "    {}",
        style::faint("link up with: ray connect <peer> (they approve it)")
    );
}

fn nearby_table(peers: &[ipc::LanPeerInfo], with_ips: bool) -> String {
    let rows = peers
        .iter()
        .take(NEARBY_SHOWN)
        .map(|p| {
            let mut cells = vec![layout::Cell::new(
                p.short_id.clone(),
                style::rose(&p.short_id),
            )];
            if with_ips {
                let addrs = if p.addrs.is_empty() {
                    "-".to_string()
                } else {
                    p.addrs.join(", ")
                };
                cells.push(layout::Cell::new(addrs.clone(), style::value(&addrs)));
            }
            let seen = format!("{}s", p.last_seen_secs);
            cells.push(layout::Cell::right(seen.clone(), style::faint(&seen)));
            cells
        })
        .collect();
    let headers: &[&str] = if with_ips {
        &["peer", "addresses", "seen"]
    } else {
        &["peer", "seen"]
    };
    table(headers, rows, 4)
}

/// Where a network block's contents come from, which is also how much of it can
/// be believed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Liveness {
    /// The daemon has the network registered: the peer rows carry real links.
    Live,
    /// Saved on disk but not registered, and no restore attempt has failed yet.
    Connecting,
    /// Saved on disk but not registered, and the last restore attempt failed.
    Offline,
}

/// The block for one saved network the daemon has not registered, ending in a
/// newline.
///
/// A restore needs the network's signed record and a coordinator that answers,
/// which after a reboot is a minute of backoff (`restore_member_network`).
/// Rendering that minute as a bare name over one line of apology hid a group the
/// config describes in full: its roster, our address on it and its join code are
/// all on disk. So draw the same block a live network gets, marked `connecting…`
/// until an attempt has actually failed and `offline` after, with every peer row
/// offline because nothing on an unregistered network is reachable. The reason,
/// when the daemon has one, is what the reader would otherwise go find in the log.
fn inactive_network_block(net: &ipc::InactiveNetwork, with_ips: bool) -> String {
    let live = if net.reason.is_some() {
        Liveness::Offline
    } else {
        Liveness::Connecting
    };
    // The caption and the reason sit directly under the header, above the roster,
    // so the group is explained before it is listed.
    let mut note = format!(
        "    {}\n",
        style::faint(match (&net.saved, live) {
            // Without a roster to show, the caption is the only place the block
            // can say that nothing on the network is reachable.
            (None, _) => {
                "saved but not connected: peers on it are unreachable. The daemon keeps retrying."
            }
            (Some(_), Liveness::Offline) => "saved but not connected: the daemon keeps retrying.",
            (Some(_), _) => "saved roster: syncing with the coordinator.",
        })
    );
    if let Some(ref reason) = net.reason {
        note.push_str(&format!(
            "    {} {}\n",
            style::label("reason"),
            style::faint(reason)
        ));
    }
    match net.saved {
        Some(ref saved) => network_block(saved, live, Some(&note), with_ips),
        // A daemon predating the saved projection sends the name alone. Say what
        // little there is rather than drop the group from the listing.
        None => format!(
            "  {}  {}\n{note}",
            style::faint(&net.name),
            style::marker("inactive"),
        ),
    }
}

/// A network's header block: the name/role/address line, plus the line that says
/// why nothing on it works when the network runs a mesh protocol version this
/// build does not speak.
///
/// Built as a string rather than printed so the flags can be tested, the way the
/// peer rows already are.
fn mode_label(mode: Option<GroupMode>) -> &'static str {
    match mode {
        Some(GroupMode::Open) => "open",
        Some(GroupMode::Restricted) => "closed",
        None => "mode unknown",
    }
}

fn network_header(net: &ipc::NetworkStatus, live: Liveness, with_ips: bool) -> String {
    use std::fmt::Write as _;

    let role = net.role.to_string();
    // member count (self excluded) belongs on the network header row. Reachable =
    // active + idle (everything not confirmed offline); on-demand nodes hold no
    // connections when idle, so counting only live connections would read "0/N".
    let reachable = net.peers.iter().filter(|p| !p.state.is_offline()).count();
    // A group drawn from disk is dimmed and says which of the two not-registered
    // states it is in, so it never reads as a working network with everyone down.
    let name = match live {
        Liveness::Live => style::bold(&net.name),
        _ => style::faint(&net.name),
    };
    let mode = mode_label(net.mode);
    let mut out = format!(
        "  {}  {}  {}",
        name,
        style::marker(&role),
        style::marker(mode)
    );
    match live {
        Liveness::Live => {}
        Liveness::Connecting => {
            let _ = write!(out, "  {}", style::marker("connecting…"));
        }
        Liveness::Offline => {
            let _ = write!(out, "  {}", style::red("offline"));
        }
    }
    // Just the hostname: the network name is already the block header, so the
    // `.{network}.ray` suffix would only repeat it.
    if let Some(ref dns) = net.my_hostname {
        let _ = write!(out, "   {}", style::value(dns));
    }
    if with_ips {
        let my_addr = net.my_ipv6.to_string();
        let _ = write!(out, "   {}", style::faint(&my_addr));
    }
    // `reachable/total` is a live reading. On a group with no registration there
    // is nothing to reach yet, and "0/3" would send the reader looking for three
    // members that are down rather than one network that has not come up.
    let members = match live {
        Liveness::Live => format!("{reachable}/{}", net.peers.len()),
        _ => net.peers.len().to_string(),
    };
    let _ = write!(
        out,
        "   {} {}",
        style::label("members"),
        style::value(&members),
    );
    if let Some(ttl) = net.ephemeral_ttl_secs {
        let _ = write!(
            out,
            "   {} {}",
            style::label("ephemeral"),
            style::value(&format_ttl(ttl)),
        );
    }
    // Both exit-node roles are worth seeing at a glance: the peer carrying our
    // internet traffic, and whether we are carrying someone else's.
    if let Some(ref gw) = net.my_exit_node {
        let _ = write!(out, "   {} {}", style::label("exit via"), style::value(gw));
    }
    if net.exit_offering {
        let _ = write!(out, "   {}", style::marker("exit node"));
    }
    // A version-incompatible network is registered but carries nothing: its
    // roster came from the signed blob, and the versioned mesh ALPN refuses
    // every dial on it. The marker mirrors the one on an incompatible peer row,
    // and the line under it names both versions, since "incompatible" alone
    // doesn't say which side is behind.
    if let Some(ref m) = net.incompatible {
        let _ = write!(out, "   {}", style::red("incompatible"));
        let _ = write!(
            out,
            "\n    {}",
            style::faint(&format!(
                "runs mesh protocol v{}, this build speaks v{}: no peer on it is reachable. \
                 Run `ray update` so both sides match.",
                m.network, m.ours
            )),
        );
    }
    out
}

fn print_network(net: &ipc::NetworkStatus, with_ips: bool) {
    println!();
    print!("{}", network_block(net, Liveness::Live, None, with_ips));
}

/// Render one network block: header with optional IP, aligned peer table,
/// and the shareable join code
/// (suppressed for direct `ray connect` networks).
///
/// Shared by live networks and by the ones still being restored, so a group does
/// not change shape the moment its coordinator answers. `note`, when given, is a
/// block of already-indented lines placed between the header and the roster.
fn network_block(
    net: &ipc::NetworkStatus,
    live: Liveness,
    note: Option<&str>,
    with_ips: bool,
) -> String {
    use std::fmt::Write as _;

    let mut out = format!("{}\n", network_header(net, live, with_ips));
    if let Some(note) = note {
        out.push_str(note);
    }

    // Invert the local alias map (alias -> identity) for identity -> alias
    // lookups when rendering peers.
    let alias_by_identity: HashMap<&str, &str> = net
        .aliases
        .iter()
        .map(|(alias, identity)| (identity.as_str(), alias.as_str()))
        .collect();

    // Peer rows align the name, optional IP, connection details, and counters.
    // Pre-measure the widest up/down counter so each arrow hugs its number (one
    // space) while the digits still right-align across rows.
    let counter_width = |pick: fn(&ipc::ConnectionInfo) -> u64| {
        net.peers
            .iter()
            .filter_map(|p| p.connection.as_ref())
            .map(|c| format_bytes(pick(c)).len())
            .max()
            .unwrap_or(0)
    };
    let format = PeerRowFormat {
        with_ips,
        up_w: counter_width(|c| c.bytes_tx),
        down_w: counter_width(|c| c.bytes_rx),
    };
    let rows = grouped_peer_rows(net, &alias_by_identity, &format);
    if rows.is_empty() {
        let _ = writeln!(out, "    {}", style::faint("(no other members)"));
    } else {
        // `indent` strips the block's trailing newline, so terminate the last
        // peer row here, otherwise the network's `join <room-id>` line below gets
        // glued onto it.
        let _ = writeln!(out, "{}", indent(&layout::columns(&rows, 3), 4));
    }

    // join code. Direct (`ray connect`) networks have no shareable room id, so
    // the join code is suppressed for them.
    if let Some(ref key) = net.network_key
        && !net.role.is_direct()
    {
        let _ = writeln!(out, "    {} {}", style::label("join"), style::rose(key));
    }
    out
}

/// Resolve a peer's local alias, if any: match its identity (user identity when
/// paired, else device endpoint id) against the inverted alias map.
fn peer_alias<'a>(
    peer: &ipc::PeerStatus,
    alias_by_identity: &HashMap<&str, &'a str>,
) -> Option<&'a str> {
    let identity = peer.user_identity.unwrap_or(peer.endpoint_id).to_string();
    alias_by_identity.get(identity.as_str()).copied()
}

/// Build every peer row for a network, grouping paired devices (those sharing a
/// `user_identity`) under a parent user row; standalone members render flat.
/// Roster order is preserved: a group is anchored where its first device appears,
/// and within a group connected devices come before offline ones. The tree branch
/// lives inside each device row's first cell (before the glyph), so every following
/// column stays on one aligned grid across flat, parent, and nested rows.
fn grouped_peer_rows(
    net: &ipc::NetworkStatus,
    alias_by_identity: &HashMap<&str, &str>,
    format: &PeerRowFormat,
) -> Vec<Vec<layout::Cell>> {
    let mut rows = Vec::new();
    let mut emitted: std::collections::HashSet<EndpointId> = std::collections::HashSet::new();
    for peer in &net.peers {
        // Group every device by the identity it belongs to: a paired secondary
        // carries its primary's `user_identity`; a primary (or a plain member)
        // carries none, so it groups under its own endpoint id.
        let uid = peer.user_identity.unwrap_or(peer.endpoint_id);
        let group: Vec<&ipc::PeerStatus> = net
            .peers
            .iter()
            .filter(|p| p.user_identity.unwrap_or(p.endpoint_id) == uid)
            .collect();

        // A lone member with no paired devices renders as a flat row (its own
        // alias, if any, keyed on its endpoint id).
        if group.len() == 1 && peer.user_identity.is_none() {
            rows.push(device_row(
                peer,
                peer_alias(peer, alias_by_identity),
                "",
                format,
            ));
            continue;
        }

        // Paired identity: emit the whole group the first time we reach any of its
        // devices, then skip its later devices.
        if !emitted.insert(uid) {
            continue;
        }
        // The primary is the device whose endpoint id *is* the user identity; the
        // rest are secondaries. Connected devices first (`false < true`); stable
        // sort preserves roster order within each half.
        let primary = group.iter().find(|p| p.endpoint_id == uid).copied();
        let mut secondaries: Vec<&ipc::PeerStatus> = group
            .iter()
            .filter(|p| p.endpoint_id != uid)
            .copied()
            .collect();
        secondaries.sort_by_key(|p| p.connection.is_none());

        match primary {
            // The primary is itself a visible member: anchor the group on its own
            // row (carrying its ip/rtt) and hang the secondaries beneath it, so the
            // user is named once, not as a bare rollup header plus a flat row.
            Some(primary) => rows.push(device_row(
                primary,
                peer_alias(primary, alias_by_identity),
                "",
                format,
            )),
            // The primary is not visible here (e.g. it is us, filtered out of our
            // own status): fall back to a synthetic rollup header over the
            // secondaries.
            None => rows.push(user_parent_row(net, uid, &secondaries, alias_by_identity)),
        }
        for (i, d) in secondaries.iter().enumerate() {
            let branch = if i + 1 == secondaries.len() {
                "   └─ "
            } else {
                "   ├─ "
            };
            rows.push(device_row(d, None, branch, format));
        }
    }
    rows
}

/// The parent row for a group of paired devices: `<glyph> <name>   N devices,
/// M online`. The glyph is online when any device in the group is. No ip/rtt on
/// the parent; the device rows beneath carry that.
fn user_parent_row(
    net: &ipc::NetworkStatus,
    uid: EndpointId,
    devices: &[&ipc::PeerStatus],
    alias_by_identity: &HashMap<&str, &str>,
) -> Vec<layout::Cell> {
    let active = devices.iter().filter(|d| d.state.is_active()).count();
    let reachable = devices.iter().filter(|d| !d.state.is_offline()).count();
    let name =
        style::printable(&user_display_name(net, uid, devices, alias_by_identity)).into_owned();
    // Glyph rolls up the group: any active device is online, else any idle device
    // is idle (presumed reachable), else offline.
    let (glyph_plain, glyph_styled) = if active > 0 {
        ("●", style::dot_online())
    } else if reachable > 0 {
        ("●", style::dot_idle())
    } else {
        ("○", style::dot_offline())
    };
    let name_plain = format!("{glyph_plain} {name}");
    let name_styled = format!("{glyph_styled} {}", style::value(&name));
    let n = devices.len();
    // Show connected devices when any, else the reachable (idle) count so an
    // all-idle group doesn't read as "0 online".
    let rollup = if active > 0 || reachable == 0 {
        format!(
            "{n} device{}, {active} online",
            if n == 1 { "" } else { "s" }
        )
    } else {
        format!(
            "{n} device{}, {reachable} idle",
            if n == 1 { "" } else { "s" }
        )
    };
    vec![
        layout::Cell::new(name_plain, name_styled),
        layout::Cell::new(rollup.clone(), style::faint(&rollup)),
    ]
}

/// Resolve a paired-device group's display name: a local alias on the user
/// identity, else your own hostname when it is your identity, else the primary
/// device's hostname if it is itself a member, else a short `user <id>` fallback.
fn user_display_name(
    net: &ipc::NetworkStatus,
    uid: EndpointId,
    devices: &[&ipc::PeerStatus],
    alias_by_identity: &HashMap<&str, &str>,
) -> String {
    if let Some(alias) = alias_by_identity.get(uid.to_string().as_str()) {
        return (*alias).to_string();
    }
    if devices.iter().any(|d| d.is_own_device)
        && let Some(h) = &net.my_hostname
    {
        return h.clone();
    }
    if let Some(h) = net
        .peers
        .iter()
        .find(|p| p.endpoint_id == uid)
        .and_then(|p| p.hostname.clone())
    {
        return h;
    }
    format!("user {}", uid.fmt_short())
}

#[derive(Default)]
struct PeerRowFormat {
    with_ips: bool,
    up_w: usize,
    down_w: usize,
}

/// One device's status row: a merged `prefix + glyph + host` first cell, then
/// an optional IP, connection details, and traffic counters. `prefix` is the
/// tree branch when nested under a user (empty for a top-level member). An `alias`
/// shows as `host [alias]` (only for standalone members; a paired device's alias
/// rides its parent row), and the network's coordinator carries a `·coord·`
/// marker. No ownership marker: an own device always nests under your own parent
/// row, which already names you, so a per-device `(your device)` would just
/// repeat it. The host is the bare hostname (no `.{network}.ray`): the
/// header names the network.
fn device_row(
    peer: &ipc::PeerStatus,
    alias: Option<&str>,
    prefix: &str,
    format: &PeerRowFormat,
) -> Vec<layout::Cell> {
    let PeerRowFormat {
        with_ips,
        up_w,
        down_w,
    } = *format;
    let base = peer
        .hostname
        .as_deref()
        .map(style::printable)
        .map(String::from)
        .unwrap_or_else(|| {
            if with_ips {
                peer.ipv6.to_string()
            } else {
                peer.endpoint_id.fmt_short().to_string()
            }
        });
    let host = match alias {
        Some(a) => format!("{base} [{a}]"),
        None => base,
    };
    let (glyph_plain, glyph_styled) = match peer.state {
        ipc::PeerState::Active => ("●", style::dot_online()),
        ipc::PeerState::Idle => ("●", style::dot_idle()),
        ipc::PeerState::Offline => ("○", style::dot_offline()),
    };
    // Active + idle peers get bright names (idle is presumed reachable); only a
    // confirmed-offline peer is faded.
    let host_style: fn(&str) -> String = if peer.state.is_offline() {
        style::faint
    } else {
        style::value
    };
    // The coordinator carries the network's secret key: it admits members and
    // signs the roster. Marked with the same `·tag·` the header uses for our own
    // role, so the word reads the same in both places. Abbreviated because it
    // rides the name column every later column aligns against.
    let (coord_plain, coord_styled) = if peer.is_coordinator {
        (
            " ·coord·".to_string(),
            format!(" {}", style::marker("coord")),
        )
    } else {
        (String::new(), String::new())
    };
    let quality = peer
        .connection
        .as_ref()
        .and_then(|connection| connection.quality_issue)
        .map(|issue| issue.to_string());
    let (quality_plain, quality_styled) = match quality {
        Some(label) => (
            format!(" ·{label}·"),
            format!(" {}", style::red(&format!("·{label}·"))),
        ),
        None => (String::new(), String::new()),
    };
    // Merge branch + glyph + host into the first cell so the branch sits before
    // the glyph and the columns after it (ip, via, …) still align across all rows.
    let name = layout::Cell::new(
        format!("{prefix}{glyph_plain} {host}{coord_plain}{quality_plain}"),
        format!(
            "{prefix}{glyph_styled} {}{coord_styled}{quality_styled}",
            host_style(&host)
        ),
    );
    let mut cells = match &peer.connection {
        Some(ci) => {
            let via = match ci.conn_type {
                ipc::ConnType::Direct => "direct",
                ipc::ConnType::Relay => "relay",
                ipc::ConnType::Tor => "tor",
                ipc::ConnType::Unknown => "?",
            };
            let (rtt_plain, rtt_styled) = match ci.rtt_ms {
                Some(ms) => {
                    let text = format!("{ms:.0}ms");
                    let styled = if peer.rtt_high {
                        style::red(&text)
                    } else {
                        style::value(&text)
                    };
                    (text, styled)
                }
                None => ("—".into(), style::faint("—")),
            };
            // One cell per direction: the counter is right-padded to the column's
            // widest value so the arrow hugs its number (single space) while the
            // digits still right-align down the column.
            let up = format!("↑ {:>up_w$}", format_bytes(ci.bytes_tx));
            let down = format!("↓ {:>down_w$}", format_bytes(ci.bytes_rx));
            vec![
                name,
                layout::Cell::new(via, style::faint(via)),
                layout::Cell::right(rtt_plain, rtt_styled),
                layout::Cell::new(up.clone(), style::faint(&up)),
                layout::Cell::new(down.clone(), style::faint(&down)),
            ]
        }
        // Offline, but a dial hit the mesh-version gate: flag it as incompatible
        // (with a `ray update` nudge) rather than a plain offline peer.
        None if peer.incompatible => vec![
            name,
            layout::Cell::new("—", style::faint("—")),
            layout::Cell::right("incompatible", style::red("incompatible")),
            layout::Cell::new("ray update", style::faint("ray update")),
        ],
        // No live connection: idle (presumed reachable, dialed on demand) vs a
        // confirmed-offline peer whose last reach failed.
        None => {
            let (label_plain, label_styled) = if peer.state.is_idle() {
                ("idle", style::faint("idle"))
            } else {
                ("offline", style::faint("offline"))
            };
            vec![
                name,
                layout::Cell::new("—", style::faint("—")),
                layout::Cell::right(label_plain, label_styled),
                layout::Cell::plain(""),
            ]
        }
    };
    if with_ips {
        let addr = peer.ipv6.to_string();
        cells.insert(1, layout::Cell::new(addr.clone(), style::faint(&addr)));
    }
    // Trailing exit-node column: which peer is carrying our internet traffic, and
    // which merely offer to. Short rows (no live connection) are padded to the
    // connected width first, so the column lands in the same place on every row.
    while cells.len() < CONNECTED_CELLS + usize::from(with_ips) {
        cells.push(layout::Cell::plain(""));
    }
    cells.push(match (peer.exit_in_use, peer.exit_node) {
        (true, _) => layout::Cell::new("in use", style::green("in use")),
        (false, true) => layout::Cell::new("offers", style::faint("offers")),
        (false, false) => layout::Cell::plain(""),
    });
    cells
}

/// Cells in a connected peer row without its optional IP column. Every row is
/// padded to the connected width before the exit column.
const CONNECTED_CELLS: usize = 5;

/// Render the trailing "pending" summary: things waiting on the user, each with
/// the command that clears it. Per-network items (firewall suggestions, join
/// requests) name their network; file/connect offers are global.
fn print_pending_summary(
    networks: &[ipc::NetworkStatus],
    pending_files: usize,
    pending_connects: usize,
) {
    let mut pending: Vec<(usize, String, String)> = Vec::new();
    for net in networks {
        if net.pending_suggestions > 0 {
            pending.push((
                net.pending_suggestions,
                pluralize(net.pending_suggestions, "firewall suggestion"),
                format!("ray firewall pending {}", net.name),
            ));
        }
        if net.pending_requests > 0 {
            pending.push((
                net.pending_requests,
                pluralize(net.pending_requests, "join request"),
                format!("ray requests {}", net.name),
            ));
        }
    }
    if pending_files > 0 {
        pending.push((
            pending_files,
            pluralize(pending_files, "file offer"),
            "ray files".to_string(),
        ));
    }
    if pending_connects > 0 {
        pending.push((
            pending_connects,
            pluralize(pending_connects, "connection request"),
            "ray connect".to_string(),
        ));
    }
    if pending.is_empty() {
        return;
    }
    println!();
    println!("  {}", style::label("pending"));
    let rows: Vec<Vec<layout::Cell>> = pending
        .iter()
        .map(|(n, what, cmd)| {
            let count = format!("({n})");
            vec![
                layout::Cell::new(count.clone(), style::rose(&count)),
                layout::Cell::new(what.clone(), style::value(what)),
                layout::Cell::new(cmd.clone(), style::faint(cmd)),
            ]
        })
        .collect();
    print!("{}", indent(&layout::columns(&rows, 3), 4));
}

/// `ray down`: put the daemon on standby (tear down the TUN, revert DNS, drop
/// connections) while leaving the daemon process running so `ray up` can
/// reactivate it without root.
pub(crate) async fn ipc_down() -> Result<()> {
    ipc_mutate(ipc::IpcMessage::Down).await
}

/// Base repository for `ray report`. Swap this for a managed upload endpoint
/// once the diagnostics service exists; the rest of the flow stays the same.
pub(crate) const REPORT_REPO_URL: &str = "https://github.com/rayfish/rayfish";

/// Ask the daemon to build a diagnostic bundle, then open a pre-filled GitHub
/// issue so the user can attach it. The bundle is built daemon-side (logs are
/// root-owned) and written to a path owned by the invoking user.
pub(crate) async fn ipc_report() -> Result<()> {
    let resp = ipc_request(ipc::IpcMessage::Report).await?;
    match resp {
        ipc::IpcMessage::ReportBundle {
            path,
            issue_title,
            issue_body,
        } => {
            println!("Diagnostic bundle written to:\n  {path}\n");
            println!(
                "Review it before sharing — it contains your logs, virtual IPs, and peer IDs,\n\
                 but no private keys."
            );
            let url = url::Url::parse_with_params(
                &format!("{REPORT_REPO_URL}/issues/new"),
                &[
                    ("title", issue_title.as_str()),
                    ("body", issue_body.as_str()),
                ],
            )?;
            println!("\nOpening a pre-filled GitHub issue — attach the bundle above.");
            if !open_url(url.as_str()) {
                println!("\nCouldn't open a browser. Open this URL manually:\n{url}");
            }
        }
        other => fail_reply("error", other),
    }
    Ok(())
}

/// Best-effort: open `url` in the user's default browser. Returns false if no
/// opener is available (e.g. headless), so the caller can print it instead.
pub(crate) fn open_url(url: &str) -> bool {
    // Windows has no `xdg-open`, and this is the one that matters most there:
    // the browser GUI is the only interface Windows gets. `url.dll` rather than
    // `cmd /c start`, which needs an empty title argument before the URL and
    // treats `&` in one as a command separator.
    #[cfg(windows)]
    let (opener, args): (&str, [&str; 2]) = ("rundll32.exe", ["url.dll,FileProtocolHandler", url]);
    #[cfg(target_os = "macos")]
    let (opener, args): (&str, [&str; 1]) = ("open", [url]);
    #[cfg(not(any(windows, target_os = "macos")))]
    let (opener, args): (&str, [&str; 1]) = ("xdg-open", [url]);
    std::process::Command::new(opener)
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub(crate) async fn ipc_set_hostname(network: &str, hostname: &str) -> Result<()> {
    ipc_mutate(ipc::IpcMessage::SetHostname {
        network: network.to_string(),
        hostname: hostname.to_string(),
    })
    .await
}

#[cfg(test)]
mod grouping_tests {

    use super::*;

    /// Daemon `Ok` messages render as one JSON object under `--json`, with no
    /// presentation-only fields.
    #[test]
    fn ok_messages_serialize_as_a_message_object() {
        let output = MessageOutput {
            message: "done",
            checked: true,
        };
        assert_eq!(
            serde_json::to_value(&output).unwrap(),
            serde_json::json!({ "message": "done" })
        );
    }

    #[test]
    fn json_status_keeps_pending_joins_when_no_network_is_active() {
        let pending = vec!["test-network".to_string()];
        let output = StatusJson {
            rootless: false,
            endpoint: String::new(),
            mdns: false,
            lan_peers: vec![],
            auto_update: false,
            active: true,
            identity: None,
            daemon_version: "test",
            networks: &[],
            network_groups: vec![],
            inactive_networks: &[],
            pending_networks: &pending,
            connection_errors: &[],
            controllers: &[],
            traffic: StatusTraffic {
                packets_rx: 0,
                packets_tx: 0,
                bytes_rx: 0,
                bytes_tx: 0,
            },
            pending: StatusPending {
                files: 0,
                connects: 0,
            },
            managed_machines: None,
        };
        let json = serde_json::to_value(output).unwrap();
        assert_eq!(
            json["pending_networks"],
            serde_json::json!(["test-network"])
        );
        assert!(json["networks"].as_array().unwrap().is_empty());
    }

    fn conn() -> ipc::ConnectionInfo {
        ipc::ConnectionInfo {
            conn_type: ipc::ConnType::Direct,
            remote_addr: None,
            rtt_ms: Some(20.0),
            bytes_tx: 0,
            bytes_rx: 0,
            datagrams_tx: 0,
            datagrams_rx: 0,
            lost_packets: 0,
            quality: ipc::ConnectionQuality::Good,
            quality_issue: None,
        }
    }

    fn peer(
        host: &str,
        user: Option<EndpointId>,
        own: bool,
        online: bool,
        incompatible: bool,
    ) -> ipc::PeerStatus {
        ipc::PeerStatus {
            endpoint_id: iroh::SecretKey::generate().public(),
            ipv6: "200::2".parse().unwrap(),
            hostname: Some(host.to_string()),
            user_identity: user,
            is_own_device: own,
            incompatible,
            connection: online.then(conn),
            rtt_high: false,
            // Mirror the daemon's derivation so the render tests see realistic state.
            state: if online {
                ipc::PeerState::Active
            } else if incompatible {
                ipc::PeerState::Offline
            } else {
                ipc::PeerState::Idle
            },
            exit_node: false,
            exit_in_use: false,
            is_coordinator: false,
        }
    }

    fn net(my_hostname: &str, peers: Vec<ipc::PeerStatus>) -> ipc::NetworkStatus {
        ipc::NetworkStatus {
            name: "n".to_string(),
            role: ipc::NetworkRole::Coordinator,
            mode: Some(GroupMode::Restricted),
            my_ipv6: "200::1".parse().unwrap(),
            my_hostname: Some(my_hostname.to_string()),
            network_key: None,
            member_count: peers.len(),
            peers,
            pending_suggestions: 0,
            pending_requests: 0,
            aliases: Default::default(),
            ephemeral_ttl_secs: None,
            my_exit_node: None,
            exit_offering: false,
            incompatible: None,
            group: None,
            created_at: None,
        }
    }

    fn render(net: &ipc::NetworkStatus) -> String {
        layout::columns(
            &grouped_peer_rows(net, &HashMap::new(), &PeerRowFormat::default()),
            3,
        )
    }

    #[test]
    fn nests_own_paired_devices_under_user() {
        let me = iroh::SecretKey::generate().public();
        // Two of my devices (one online, one offline) plus a standalone member.
        let net = net(
            "laptop",
            vec![
                peer("phone", Some(me), true, true, false),
                peer("tablet", Some(me), true, false, false),
                peer("server", None, false, true, false),
            ],
        );
        let out = render(&net);
        // Parent row labelled by my hostname with a rollup, and a tree branch.
        assert!(out.contains("laptop"), "{out}");
        assert!(out.contains("2 devices, 1 online"), "{out}");
        assert!(out.contains("└─"), "{out}");
        // Parent sits before its devices; connected device before the offline one.
        let at = |s: &str| out.find(s).unwrap();
        assert!(at("laptop") < at("phone"));
        assert!(at("phone") < at("tablet"));
        // Standalone member still renders flat.
        assert!(out.contains("server"));
    }

    /// The address column has to be one this node can send to, and the mesh
    /// IPv6 is the only one there is. It is also the column people copy into
    /// `ssh`, so a stale IPv4 here would be worse than a wide row.
    #[test]
    fn peer_rows_carry_the_reachable_address() {
        let mut p = peer("dev", None, false, true, false);
        p.ipv6 = "200::9".parse().unwrap();
        let net = net("laptop", vec![p]);

        let out = network_block(&net, Liveness::Live, None, true);
        assert!(out.contains("200::9"), "{out}");
        assert!(!out.contains("100.64."), "{out}");
    }

    #[test]
    fn network_addresses_are_opt_in_for_live_and_saved_rosters() {
        let primary = peer("build-box", None, false, true, false);
        let secondary = peer("tablet", Some(primary.endpoint_id), false, false, false);
        let incompatible = peer("old-box", None, false, false, true);
        let mut unnamed = peer("", None, false, false, false);
        unnamed.hostname = None;
        unnamed.state = ipc::PeerState::Offline;
        let short_id = unnamed.endpoint_id.fmt_short().to_string();
        let network = net("laptop", vec![primary, secondary, incompatible, unnamed]);
        let saved = ipc::InactiveNetwork {
            name: network.name.clone(),
            reason: None,
            saved: Some(network.clone()),
        };
        for with_ips in [false, true] {
            for out in [
                network_block(&network, Liveness::Live, None, with_ips),
                inactive_network_block(&saved, with_ips),
            ] {
                assert_eq!(out.contains("200::1"), with_ips, "{out}");
                assert_eq!(out.contains("200::2"), with_ips, "{out}");
                for label in [
                    "laptop",
                    "build-box",
                    "tablet",
                    "old-box",
                    "direct",
                    "idle",
                    "offline",
                    "incompatible",
                ] {
                    assert!(out.contains(label), "{out}");
                }
                if !with_ips {
                    assert!(out.contains(&short_id), "{out}");
                }
            }
        }
    }

    #[test]
    fn nearby_addresses_and_their_column_are_opt_in() {
        let endpoint_id = iroh::SecretKey::generate().public();
        let short_id = endpoint_id.fmt_short().to_string();
        let peers = vec![ipc::LanPeerInfo {
            endpoint_id,
            short_id: short_id.clone(),
            addrs: vec![
                "192.0.2.1:1234".to_string(),
                "[2001:db8::1]:1234".to_string(),
            ],
            last_seen_secs: 7,
            shared_network: None,
        }];
        for with_ips in [false, true] {
            let out = nearby_table(&peers, with_ips);
            assert!(out.contains(&short_id) && out.contains("7s"), "{out}");
            assert_eq!(out.contains("addresses"), with_ips, "{out}");
            for addr in &peers[0].addrs {
                assert_eq!(out.contains(addr), with_ips, "{out}");
            }
        }
    }

    /// Which node admits members and signs the roster is not derivable from a
    /// peer row otherwise: every member looks alike, and the header's role names
    /// only ourselves.
    #[test]
    fn marks_the_coordinator_among_the_peers() {
        let mut coord = peer("hub", None, false, true, false);
        coord.is_coordinator = true;
        let net = net("laptop", vec![coord, peer("dev", None, false, true, false)]);

        let out = render(&net);
        assert_eq!(out.matches("·coord·").count(), 1, "{out}");
        let coord_line = out
            .lines()
            .find(|l| l.contains("hub"))
            .expect("coordinator row");
        assert!(coord_line.contains("·coord·"), "{out}");
    }

    #[test]
    fn marks_a_peer_with_a_degraded_connection() {
        let mut slow = peer("slow-peer", None, false, true, false);
        let connection = slow.connection.as_mut().expect("peer is active");
        connection.quality = ipc::ConnectionQuality::Degraded;
        connection.quality_issue = Some(ipc::ConnectionIssue::PacketLoss);

        let out = render(&net("laptop", vec![slow]));
        let slow_line = out
            .lines()
            .find(|line| line.contains("slow-peer"))
            .expect("peer row");
        assert!(slow_line.contains("·packet loss·"), "{out}");
    }

    #[test]
    fn visible_primary_anchors_its_own_group() {
        // Viewing a *foreign* user whose primary device is itself a visible member
        // (endpoint id == user identity) plus one paired secondary. The primary
        // must anchor the group on its own row, not appear once flat and once as a
        // separate rollup header (the `laptop ... / laptop ...` duplication bug).
        let laptop = iroh::SecretKey::generate().public();
        let primary = ipc::PeerStatus {
            endpoint_id: laptop,
            ipv6: "200::3".parse().unwrap(),
            hostname: Some("laptop".to_string()),
            user_identity: None,
            is_own_device: false,
            incompatible: false,
            connection: Some(conn()),
            rtt_high: false,
            state: ipc::PeerState::Active,
            exit_node: false,
            exit_in_use: false,
            is_coordinator: false,
        };
        let secondary = peer("sm-f966b", Some(laptop), false, false, false);
        let net = net("umbrel", vec![primary, secondary]);
        let out = render(&net);

        // "laptop" is named exactly once, and there is no synthetic rollup header.
        assert_eq!(out.matches("laptop").count(), 1, "{out}");
        assert!(!out.contains("device"), "unexpected rollup header:\n{out}");
        // The secondary nests under the primary's row.
        assert!(out.contains("└─"), "{out}");
        let at = |s: &str| out.find(s).unwrap();
        assert!(at("laptop") < at("sm-f966b"), "{out}");
    }

    #[test]
    fn names_the_exit_node_actually_carrying_our_traffic() {
        // Two peers offer an exit; only one is carrying us. With several exit nodes
        // on a network, "(exit)" on both would say nothing about where our packets
        // are going, so the one in use is called out.
        let mut offering = peer("gw-a", None, false, true, false);
        offering.exit_node = true;
        let mut in_use = peer("gw-b", None, false, true, false);
        in_use.exit_node = true;
        in_use.exit_in_use = true;
        let plain = peer("srv", None, false, true, false);
        let out = render(&net("laptop", vec![offering, in_use, plain]));
        let row = |host: &str| {
            out.lines()
                .find(|l| l.contains(host))
                .unwrap_or_else(|| panic!("no row for {host}:\n{out}"))
                .to_string()
        };
        assert!(row("gw-a").contains("offers"), "{out}");
        assert!(row("gw-b").contains("in use"), "{out}");
        // A peer with no exit role gets a blank cell, not a stray label.
        let plain = row("srv");
        assert!(
            !plain.contains("offers") && !plain.contains("in use"),
            "{out}"
        );
    }

    #[test]
    fn flags_incompatible_offline_peer() {
        let net = net("laptop", vec![peer("oldbox", None, false, false, true)]);
        let out = render(&net);
        assert!(out.contains("oldbox"));
        assert!(out.contains("incompatible"), "{out}");
        assert!(out.contains("ray update"), "{out}");
        assert!(!out.contains("offline"), "{out}");
    }

    /// A network whose record advertises a mesh version this build doesn't speak
    /// registers from its signed blob but carries nothing, so the header has to
    /// say so. Rendering it as an ordinary network is how a mesh that moved on
    /// without you looks exactly like one that works.
    #[test]
    fn flags_an_incompatible_network() {
        let mut n = net("laptop", vec![peer("oldbox", None, false, false, true)]);
        n.incompatible = Some(ipc::MeshVersionMismatch {
            network: 2,
            ours: 4,
        });
        let out = network_header(&n, Liveness::Live, false);
        assert!(out.contains("incompatible"), "{out}");
        // Both versions, so the reader can tell which side is behind.
        assert!(out.contains("v2"), "{out}");
        assert!(out.contains("v4"), "{out}");
        assert!(out.contains("ray update"), "{out}");
    }

    /// The same header on a healthy network carries none of that.
    #[test]
    fn a_compatible_network_header_carries_no_version_flag() {
        let out = network_header(
            &net("laptop", vec![peer("srv", None, false, true, false)]),
            Liveness::Live,
            false,
        );
        assert!(!out.contains("incompatible"), "{out}");
        assert!(!out.contains("ray update"), "{out}");
    }

    #[test]
    fn network_header_shows_known_mode_and_unknown_member_mode() {
        let mut n = net("laptop", vec![]);
        assert!(network_header(&n, Liveness::Live, false).contains("closed"));

        n.mode = Some(GroupMode::Open);
        assert!(network_header(&n, Liveness::Live, false).contains("open"));

        n.role = ipc::NetworkRole::Member;
        n.mode = None;
        assert!(network_header(&n, Liveness::Live, false).contains("unknown"));
    }

    /// A saved network the daemon never registered still has to appear. The
    /// daemon reports it (the CLI cannot read the daemon's config: on macOS it
    /// is root-owned and `ray status` runs as someone else), and the reason it
    /// carries is what the reader would otherwise have to go find in the log.
    #[test]
    fn lists_a_saved_network_the_daemon_never_registered() {
        let out = inactive_network_block(
            &ipc::InactiveNetwork {
                name: "homelab".to_string(),
                reason: Some("runs mesh protocol v2, this build speaks v4".to_string()),
                saved: None,
            },
            false,
        );
        assert!(out.contains("homelab"), "{out}");
        assert!(out.contains("inactive"), "{out}");
        assert!(out.contains("peers on it are unreachable"), "{out}");
        assert!(out.contains("runs mesh protocol v2"), "{out}");
    }

    /// Before the first attempt fails there is no reason to give, and an empty
    /// `reason` line would read as one.
    #[test]
    fn an_inactive_network_without_a_reason_prints_no_reason_line() {
        let out = inactive_network_block(
            &ipc::InactiveNetwork {
                name: "homelab".to_string(),
                reason: None,
                saved: None,
            },
            false,
        );
        assert!(out.contains("homelab"), "{out}");
        assert!(!out.contains("reason"), "{out}");
    }

    #[test]
    fn single_device_group_reads_singular() {
        let me = iroh::SecretKey::generate().public();
        let net = net("laptop", vec![peer("phone", Some(me), true, true, false)]);
        let out = render(&net);
        assert!(out.contains("1 device, 1 online"), "{out}");
    }

    /// The roster a saved-but-unregistered network carries: every peer known
    /// from disk, none of them reachable yet.
    fn saved_roster(hosts: &[&str]) -> ipc::NetworkStatus {
        let peers = hosts
            .iter()
            .map(|h| ipc::PeerStatus {
                endpoint_id: iroh::SecretKey::generate().public(),
                ipv6: "200::2".parse().unwrap(),
                hostname: Some((*h).to_string()),
                user_identity: None,
                is_own_device: false,
                incompatible: false,
                connection: None,
                rtt_high: false,
                state: ipc::PeerState::Offline,
                exit_node: false,
                exit_in_use: false,
                is_coordinator: false,
            })
            .collect();
        let mut n = net("laptop", peers);
        n.name = "homelab".to_string();
        n.role = ipc::NetworkRole::Member;
        n.mode = None;
        n.network_key = Some("ray1abcd".to_string());
        n
    }

    /// A group the daemon is still restoring has to look like a group, not like
    /// a one-line apology: the roster is on disk, so the members, our address
    /// and the join code are all knowable before the coordinator answers.
    #[test]
    fn a_connecting_group_lists_its_saved_roster() {
        let out = inactive_network_block(
            &ipc::InactiveNetwork {
                name: "homelab".to_string(),
                reason: None,
                saved: Some(saved_roster(&["desktop", "phone"])),
            },
            false,
        );
        assert!(out.contains("homelab"), "{out}");
        assert!(out.contains("connecting"), "{out}");
        assert!(out.contains("desktop") && out.contains("phone"), "{out}");
        assert!(out.contains("ray1abcd"), "{out}");
        // Nothing has failed yet, so the header does not claim it has. The peer
        // rows still read offline: nothing on an unregistered network is
        // reachable.
        let header = out.lines().next().unwrap();
        assert!(header.contains("connecting"), "{out}");
        assert!(!header.contains("offline"), "{out}");
        assert!(!out.contains("reason"), "{out}");
    }

    /// Once a restore attempt has actually failed, "connecting" is a lie: the
    /// group reads offline and says why.
    #[test]
    fn a_group_whose_restore_failed_reads_offline() {
        let out = inactive_network_block(
            &ipc::InactiveNetwork {
                name: "homelab".to_string(),
                reason: Some("runs mesh protocol v2, this build speaks v4".to_string()),
                saved: Some(saved_roster(&["desktop"])),
            },
            false,
        );
        let header = out.lines().next().unwrap();
        assert!(header.contains("offline"), "{out}");
        assert!(!header.contains("connecting"), "{out}");
        assert!(out.contains("runs mesh protocol v2"), "{out}");
        assert!(out.contains("desktop"), "{out}");
    }

    /// The member count on a group with no live link is a plain total: the
    /// live header's `reachable/total` would read `0/3` and invite the reader
    /// to go looking for the three that are down.
    #[test]
    fn a_connecting_group_counts_members_without_a_reachable_split() {
        let out = network_header(&saved_roster(&["a", "b", "c"]), Liveness::Connecting, false);
        assert!(out.contains("members 3"), "{out}");
        assert!(!out.contains("0/3"), "{out}");
    }

    /// A daemon predating the saved projection sends no roster. The group still
    /// has to be named rather than vanish.
    #[test]
    fn a_group_from_a_daemon_without_a_saved_roster_still_gets_named() {
        let out = inactive_network_block(
            &ipc::InactiveNetwork {
                name: "homelab".to_string(),
                reason: None,
                saved: None,
            },
            false,
        );
        assert!(out.contains("homelab"), "{out}");
        assert!(out.contains("inactive"), "{out}");
    }
}
