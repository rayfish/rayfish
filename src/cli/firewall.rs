//! CLI firewall + declarative-apply handlers and their parsers/renderers.

use std::collections::{BTreeSet, HashSet};
use std::io::IsTerminal;

use crate::*;
use firewall::Action;
use ipc::{FirewallKey, GlobalKey, NetworkKey, NodeKey, NodeStatus};

#[derive(serde::Serialize)]
struct FirewallStateOutput<'a> {
    default_inbound: Action,
    default_outbound: Action,
    reject: bool,
    disabled: bool,
    rules: &'a [ipc::FirewallRuleView],
    #[serde(skip)]
    peers: &'a [term_firewall::PeerDisplay],
}

impl DisplayOut for FirewallStateOutput<'_> {
    fn print_human(&self) {
        print!(
            "{}",
            render_firewall_rules(
                Some((self.default_inbound, self.default_outbound)),
                self.reject,
                self.disabled,
                self.rules,
                Some(self.peers),
            )
        );
    }
}

#[derive(serde::Serialize)]
struct FirewallAutoAcceptOutput {
    enabled: bool,
}

impl DisplayOut for FirewallAutoAcceptOutput {
    fn print_human(&self) {
        println!(
            "auto-accept-firewall = {}",
            if self.enabled { "on" } else { "off" }
        );
    }
}

#[derive(serde::Serialize)]
struct SshNetworkOutput<'a> {
    network: &'a str,
    allow: &'a [ipc::SshAllowView],
}

#[derive(serde::Serialize)]
struct SshStateOutput<'a> {
    enabled: bool,
    port: u16,
    networks: Vec<SshNetworkOutput<'a>>,
}

impl DisplayOut for SshStateOutput<'_> {
    fn print_human(&self) {
        println!(
            "mesh SSH: {} (port {})",
            if self.enabled { "on" } else { "off" },
            self.port
        );
        if self.networks.is_empty() {
            println!("  (no SSH allow rules)");
            return;
        }
        for network in &self.networks {
            let entries: Vec<String> = network
                .allow
                .iter()
                .map(|rule| {
                    let peer = if rule.peer == "*" || rule.peer.len() <= 12 {
                        rule.peer.clone()
                    } else {
                        format!("{}…", &rule.peer[..12])
                    };
                    // Empty users permits the non-root default; `*` includes root.
                    let users = if rule.users.is_empty() {
                        "any non-root user".to_string()
                    } else if rule.users.iter().any(|user| user == "*") {
                        "any user".to_string()
                    } else {
                        rule.users.join(",")
                    };
                    format!("{peer} → {users}")
                })
                .collect();
            println!("  {}: {}", network.network, entries.join("; "));
        }
        // Rules on an off server do not affect mesh traffic.
        if !self.enabled {
            println!("\nThese rules are not in effect: mesh SSH is off.");
            println!("Start the server with `ray ssh on`.");
            return;
        }
        println!("\nSelf-SSH permits your local account; root may select any account.");
    }
}

#[derive(serde::Serialize)]
struct PendingFirewallOutput<'a> {
    network: &'a str,
    rules: &'a [ipc::FirewallRuleView],
    #[serde(skip)]
    peers: &'a [term_firewall::PeerDisplay],
}

impl DisplayOut for PendingFirewallOutput<'_> {
    fn print_human(&self) {
        if self.rules.is_empty() {
            println!("\n  {}\n", style::faint("no pending suggested rules"));
        } else {
            print!(
                "{}",
                render_pending_rules(self.network, self.rules, self.peers)
            );
        }
    }
}

/// The packet a `ray firewall test` asked about, which its reply does not repeat.
struct Probe {
    direction: firewall::Direction,
    protocol: firewall::Protocol,
    port: Option<u16>,
}

#[derive(serde::Serialize)]
struct FirewallTestOutput {
    peer: String,
    /// The identity the rules were matched against, as a short id.
    identity: String,
    direction: firewall::Direction,
    protocol: firewall::Protocol,
    port: Option<u16>,
    action: Action,
    /// `rule`, `default`, or `disabled` (the firewall is off).
    decided_by: &'static str,
    rule_index: Option<usize>,
    rule: Option<ipc::FirewallRuleView>,
    #[serde(skip)]
    matched_peer: Option<term_firewall::PeerDisplay>,
    reject: bool,
    return_traffic: bool,
    networks: Vec<String>,
    connected: bool,
}

impl DisplayOut for FirewallTestOutput {
    fn print_human(&self) {
        let word = if self.reject {
            "reject".to_string()
        } else {
            self.action.to_string()
        };
        let verdict = if self.action.is_deny() {
            style::red(&word)
        } else {
            style::green(&word)
        };
        let port = self.port.map(|port| format!("/{port}")).unwrap_or_default();
        let towards = match self.direction {
            firewall::Direction::In => "from",
            firewall::Direction::Out => "to",
        };
        println!(
            "\n  {verdict}  {} {}{port} {towards} {}\n",
            self.direction,
            self.protocol,
            style::value(&self.peer)
        );
        match (self.rule_index, &self.rule) {
            (Some(index), Some(rule)) => {
                let peer = self
                    .matched_peer
                    .clone()
                    .unwrap_or_else(|| term_firewall::PeerDisplay::from_resolved(&rule.peer, None));
                let include_port = rule.protocol != firewall::Protocol::Icmp;
                let line = layout::columns(&[rule_row(index, rule, &peer, include_port)], 2);
                println!("{}", indent(&line, 2));
            }
            _ if self.decided_by == "disabled" => println!(
                "  {}",
                style::red("the firewall is off, so every packet passes (ray firewall on)")
            ),
            _ => {
                println!(
                    "  no rule matched, so default {} applies: {}",
                    self.direction, self.action
                );
                if self.return_traffic {
                    println!(
                        "  {}",
                        style::faint("replies to connections this device opens still get in")
                    );
                }
            }
        }
        // What a network-scoped rule matched against, moot with the firewall off.
        if self.decided_by == "disabled" {
            println!();
            return;
        }
        let networks = if self.networks.is_empty() {
            "none".to_string()
        } else {
            self.networks.join(", ")
        };
        let source = if self.connected {
            ""
        } else {
            " (peer offline: from the rosters)"
        };
        println!(
            "\n  {}  {networks}{}\n",
            style::label("shared networks"),
            style::faint(source)
        );
    }
}

pub(crate) async fn ipc_firewall(action: FirewallAction) -> Result<()> {
    let req = match action {
        FirewallAction::Suggest {
            network,
            subject,
            allow,
            deny,
        } => return ipc_firewall_suggest(&network, &subject, allow, deny).await,
        FirewallAction::Pending { network } => return ipc_firewall_pending(&network).await,
        FirewallAction::Ssh { action } => return ipc_firewall_ssh(action).await,
        action => to_ipc(action)?,
    };
    if let ipc::IpcMessage::FirewallTest {
        direction,
        protocol,
        port,
        ..
    } = &req
    {
        let probe = Probe {
            direction: *direction,
            protocol: *protocol,
            port: *port,
        };
        return ipc_firewall_test(req, probe).await;
    }
    match ipc_request(req).await? {
        ipc::IpcMessage::Ok { message } => print_message(&message)?,
        ipc::IpcMessage::ConfigValues { rows } => {
            let enabled = rows.first().is_some_and(|(_, v)| {
                crate::config::settings::parse_bool(v, false).unwrap_or(false)
            });
            printout(&FirewallAutoAcceptOutput { enabled })?;
        }
        ipc::IpcMessage::FirewallState {
            default_inbound,
            default_outbound,
            reject,
            disabled,
            rules,
        } => {
            let status = match json_enabled() {
                true => None,
                false => ipc_status_full().await.ok(),
            };
            let peers = resolve_firewall_peers(&rules, status.as_ref());
            printout(&FirewallStateOutput {
                default_inbound,
                default_outbound,
                reject,
                disabled,
                rules: &rules,
                peers: &peers,
            })?;
        }
        other => fail_reply("firewall", other),
    }
    Ok(())
}

/// `ray firewall test`: send the request [`to_ipc`] built and print the verdict.
async fn ipc_firewall_test(req: ipc::IpcMessage, probe: Probe) -> Result<()> {
    match ipc_request(req).await? {
        ipc::IpcMessage::FirewallTestResult {
            peer_name,
            identity,
            action,
            rule_index,
            rule,
            disabled,
            reject,
            return_traffic,
            networks,
            connected,
        } => {
            // Name the rule's peer as `ray firewall show` does.
            let matched_peer = if !json_enabled()
                && let Some(rule) = &rule
            {
                let status = ipc_status_full().await.ok();
                Some(resolve_firewall_peer(rule, status.as_ref()))
            } else {
                None
            };
            let decided_by = if disabled {
                "disabled"
            } else if rule.is_some() {
                "rule"
            } else {
                "default"
            };
            printout(&FirewallTestOutput {
                peer: peer_name,
                identity,
                direction: probe.direction,
                protocol: probe.protocol,
                port: probe.port,
                action,
                decided_by,
                rule_index,
                rule,
                matched_peer,
                reject,
                return_traffic,
                networks,
                connected,
            })?;
        }
        other => fail_reply("firewall test", other),
    }
    Ok(())
}

/// Map a `ray firewall` subcommand onto the IPC request that serves it. The
/// single-value toggles carry no variant of their own: they name a settings key
/// and hand the raw `on|off` / `allow|deny` word to the daemon, which parses it
/// through the registry (`config::settings`). Kept as its own function so the
/// mapping is unit-testable without a daemon.
///
/// A bad word is still rejected here, by [`parse_on_off`]: `ray firewall` prints
/// a daemon error without failing the command, so a typo caught only
/// server-side would exit 0 instead of 1.
fn to_ipc(action: FirewallAction) -> Result<ipc::IpcMessage> {
    Ok(match action {
        FirewallAction::Add {
            direction,
            action,
            proto,
            port,
            peer,
            network,
        } => ipc::IpcMessage::FirewallAdd {
            direction: direction.parse().map_err(anyhow::Error::msg)?,
            action: action.parse().map_err(anyhow::Error::msg)?,
            protocol: proto.parse().map_err(anyhow::Error::msg)?,
            port,
            peer,
            network,
        },
        FirewallAction::Remove { index } => ipc::IpcMessage::FirewallRemove { index },
        FirewallAction::Show => ipc::IpcMessage::FirewallShow,
        FirewallAction::Test {
            peer,
            spec,
            direction,
            network,
        } => {
            let (protocol, port) = firewall::parse_probe(&spec)?;
            ipc::IpcMessage::FirewallTest {
                peer,
                direction: direction.parse().map_err(anyhow::Error::msg)?,
                protocol,
                port,
                network,
            }
        }
        FirewallAction::Default { action } => {
            // Lowercased to match the daemon's own parse (`settings::apply_firewall`):
            // otherwise `ray firewall default ALLOW` fails here while
            // `ray config set firewall.default-in ALLOW`, the same setting, works.
            let action = action.to_lowercase();
            action
                .parse::<firewall::Action>()
                .map_err(anyhow::Error::msg)?;
            crate::config_set(NodeKey::Firewall(FirewallKey::DefaultIn), action)
        }
        FirewallAction::Reject { state } => {
            parse_on_off(&state)?;
            crate::config_set(NodeKey::Firewall(FirewallKey::Reject), state)
        }
        FirewallAction::On => crate::config_set(NodeKey::Firewall(FirewallKey::Enabled), "on"),
        FirewallAction::Off => crate::config_set(NodeKey::Firewall(FirewallKey::Enabled), "off"),
        FirewallAction::Accept { network } => ipc::IpcMessage::FirewallAccept { network },
        FirewallAction::Deny { network } => ipc::IpcMessage::FirewallDeny { network },
        FirewallAction::AutoAccept {
            network,
            state: Some(state),
        } => {
            parse_on_off(&state)?;
            ipc::IpcMessage::NetConfigSet {
                network,
                key: NetworkKey::AutoAcceptFirewall,
                value: state,
            }
        }
        FirewallAction::AutoAccept {
            network,
            state: None,
        } => ipc::IpcMessage::NetConfigGet {
            network,
            key: Some(NetworkKey::AutoAcceptFirewall),
        },
        // Handled by `ipc_firewall` (need extra round trips / interaction).
        FirewallAction::Suggest { .. }
        | FirewallAction::Pending { .. }
        | FirewallAction::Ssh { .. } => unreachable!(),
    })
}

/// Map a `ray firewall ssh` subcommand onto its IPC request. `on|off` is the
/// `ssh` settings key: the daemon serves it through the handler that also seeds
/// the configured port's passthrough and starts/stops the listener.
fn ssh_to_ipc(action: SshAction) -> ipc::IpcMessage {
    match action {
        SshAction::On => crate::config_set(NodeKey::Global(GlobalKey::Ssh), "on"),
        SshAction::Off => crate::config_set(NodeKey::Global(GlobalKey::Ssh), "off"),
        SshAction::Allow {
            network,
            peer,
            user,
        } => ipc::IpcMessage::FirewallSshAllow {
            network,
            peer,
            users: user,
            allow: true,
        },
        SshAction::Deny { network, peer } => ipc::IpcMessage::FirewallSshAllow {
            network,
            peer,
            users: vec![],
            allow: false,
        },
        SshAction::Show { .. } => ipc::IpcMessage::FirewallSshShow,
    }
}

/// Toggle the embedded mesh SSH server or manage per-network allow lists.
pub(crate) async fn ipc_firewall_ssh(action: SshAction) -> Result<()> {
    // `show` filters the reply client-side, so keep its network before the move.
    let filter = match &action {
        SshAction::Show { network } => network.clone(),
        _ => None,
    };
    let req = ssh_to_ipc(action);
    let resp = ipc_request(req).await?;
    match resp {
        ipc::IpcMessage::Ok { message } => print_message(&message)?,
        ipc::IpcMessage::FirewallSshState {
            enabled,
            port,
            networks,
        } => render_ssh_state(enabled, port, networks, filter.as_deref())?,
        other => fail_reply("ssh", other),
    }
    Ok(())
}

/// Render `ray firewall ssh show` output (or JSON), optionally filtered to one
/// network.
fn render_ssh_state(
    enabled: bool,
    port: u16,
    networks: Vec<(String, Vec<ipc::SshAllowView>)>,
    filter: Option<&str>,
) -> Result<()> {
    let networks = networks
        .iter()
        .filter(|(network, _)| filter.is_none_or(|name| name == network))
        .map(|(network, allow)| SshNetworkOutput { network, allow })
        .collect();
    printout(&SshStateOutput {
        enabled,
        port,
        networks,
    })
}

/// Resolve within the rule's network, including local aliases and every device
/// for a user grant. Prefer local aliases when present; keep the short identity
/// if it is unknown or matches more than one identity.
fn firewall_peer_name(
    rule: &ipc::FirewallRuleView,
    self_id: &EndpointId,
    networks: &[ipc::NetworkStatus],
) -> String {
    let mut identities = HashSet::new();
    let mut aliases = BTreeSet::new();
    let mut names = BTreeSet::new();
    for network in networks {
        if rule.network != "any" && rule.network != network.name {
            continue;
        }
        if rule.peer == self_id.fmt_short().to_string() {
            identities.insert(*self_id);
            if let Some(hostname) = &network.my_hostname {
                names.insert(hostname.as_str());
            }
        }
        for (alias, raw_id) in &network.aliases {
            if let Ok(identity) = raw_id.parse::<EndpointId>()
                && rule.peer == identity.fmt_short().to_string()
            {
                identities.insert(identity);
                aliases.insert(alias.as_str());
            }
        }
        for peer in &network.peers {
            for identity in [Some(peer.endpoint_id), peer.user_identity]
                .into_iter()
                .flatten()
            {
                if rule.peer == identity.fmt_short().to_string() {
                    identities.insert(identity);
                    if let Some(hostname) = &peer.hostname {
                        names.insert(hostname.as_str());
                    }
                }
            }
        }
    }
    if identities.len() == 1 {
        if !aliases.is_empty() {
            aliases.into_iter().collect::<Vec<_>>().join(", ")
        } else if !names.is_empty() {
            names.into_iter().collect::<Vec<_>>().join(", ")
        } else {
            rule.peer.clone()
        }
    } else {
        rule.peer.clone()
    }
}

fn resolve_firewall_peer(
    rule: &ipc::FirewallRuleView,
    status: Option<&(EndpointId, Vec<ipc::NetworkStatus>)>,
) -> term_firewall::PeerDisplay {
    match status {
        Some((self_id, networks)) => {
            let resolved = firewall_peer_name(rule, self_id, networks);
            term_firewall::PeerDisplay::from_resolved(&rule.peer, Some(&resolved))
        }
        None => term_firewall::PeerDisplay::from_resolved(&rule.peer, None),
    }
}

fn resolve_firewall_peers(
    rules: &[ipc::FirewallRuleView],
    status: Option<&(EndpointId, Vec<ipc::NetworkStatus>)>,
) -> Vec<term_firewall::PeerDisplay> {
    rules
        .iter()
        .map(|r| resolve_firewall_peer(r, status))
        .collect()
}

/// Render firewall posture and rules in plain English. `default` is the
/// catch-all action shown as a header.
pub(crate) fn render_firewall_rules(
    default: Option<(firewall::Action, firewall::Action)>,
    reject: bool,
    disabled: bool,
    rules: &[ipc::FirewallRuleView],
    peers: Option<&[term_firewall::PeerDisplay]>,
) -> String {
    let mut out = String::from("\n");
    if default.is_some() {
        // The rayfish firewall is separate from (and applies on top of) the host
        // OS / kernel firewall; both must allow a packet for it to pass.
        out.push_str(&format!(
            "  {}\n\n",
            style::faint("mesh firewall (separate from your host/kernel firewall)")
        ));
    }
    if disabled && default.is_some() {
        out.push_str(&format!(
            "  {}  {}\n\n",
            style::label("status     "),
            style::red("disabled (all packets allowed; ray firewall on to re-enable)")
        ));
    }
    if let Some((inbound, outbound)) = default {
        let styled = |a: firewall::Action| {
            let s = a.to_string();
            if a.is_deny() {
                style::red(&s)
            } else {
                style::green(&s)
            }
        };
        out.push_str(&format!(
            "  {}  {}\n",
            style::label("default in "),
            styled(inbound)
        ));
        out.push_str(&format!(
            "  {}  {}\n",
            style::label("default out"),
            styled(outbound)
        ));
        let reject_styled = if reject {
            style::green("on")
        } else {
            style::faint("off")
        };
        out.push_str(&format!(
            "  {}  {}\n\n",
            style::label("reject     "),
            reject_styled
        ));
    }
    if rules.is_empty() {
        out.push_str(&format!("  {}\n", style::faint("(no rules)")));
        return out;
    }
    let include_port = rules.iter().any(|r| r.protocol != firewall::Protocol::Icmp);
    let rows: Vec<_> = rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let peer = peers
                .and_then(|list| list.get(i))
                .cloned()
                .unwrap_or_else(|| term_firewall::PeerDisplay::from_resolved(&r.peer, None));
            rule_row(i, r, &peer, include_port)
        })
        .collect();
    out.push_str(&indent(&layout::columns(&rows, 2), 4));
    out.push_str("\n\n");
    out
}

/// Non-interactive (piped) output for `ray firewall pending`: header, collapsed
/// summary when multiple rules group together, and the numbered rule lines.
fn render_pending_rules(
    network: &str,
    rules: &[ipc::FirewallRuleView],
    peers: &[term_firewall::PeerDisplay],
) -> String {
    let safe_net = style::printable(network);
    let count = match rules.len() {
        1 => "1 firewall rule".to_string(),
        n => format!("{n} firewall rules"),
    };
    let mut out = format!(
        "\n  {} {}\n",
        style::bold(&safe_net),
        style::faint(&format!("suggests {count}")),
    );
    let summary = term_firewall::summarize_rules(rules, peers);
    if summary.len() < rules.len() {
        for item in &summary {
            out.push_str(&format!("    {}\n", item.styled));
        }
    }
    out.push('\n');
    let include_port = rules.iter().any(|r| r.protocol != firewall::Protocol::Icmp);
    let rows: Vec<_> = rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let peer = peers
                .get(i)
                .cloned()
                .unwrap_or_else(|| term_firewall::PeerDisplay::from_resolved(&r.peer, None));
            rule_row(i, r, &peer, include_port)
        })
        .collect();
    out.push_str(&indent(&layout::columns(&rows, 2), 4));
    out.push_str("\n\n");
    out
}

/// One rule as a numbered plain-English row, as `ray firewall show` numbers it.
fn rule_row(
    index: usize,
    r: &ipc::FirewallRuleView,
    peer: &term_firewall::PeerDisplay,
    include_port: bool,
) -> Vec<layout::Cell> {
    let mut cells = vec![
        layout::Cell::right(index.to_string(), style::faint(&index.to_string())),
        term_firewall::action_cell(r.action),
    ];
    cells.extend(term_firewall::describe_rule_cells(r, peer, include_port));
    if let Some(source) = r.suggested_by.as_deref() {
        let safe = style::printable(source);
        cells.push(layout::Cell::new(
            format!("·suggested by {safe}·"),
            style::marker(&format!("suggested by {safe}")),
        ));
    }
    cells
}

/// `ray firewall pending`: fetch the queued suggestions, then either run the
/// interactive picker (TTY) or print a static list (piped / `--json`).
pub(crate) async fn ipc_firewall_pending(network: &str) -> Result<()> {
    let pending = ipc_request(ipc::IpcMessage::FirewallPending {
        network: network.to_string(),
    })
    .await?;
    let rules = match pending {
        ipc::IpcMessage::FirewallPendingResponse { rules, .. } => rules,
        other => fail_reply("firewall pending", other),
    };
    // Name each rule's peer as `ray firewall show` does; JSON keeps the
    // short id. The rules themselves keep it too: the daemon matches on it.
    let status = match json_enabled() {
        true => None,
        false => ipc_status_full().await.ok(),
    };
    let peers = resolve_firewall_peers(&rules, status.as_ref());

    // JSON and non-interactive output stop before the picker can mutate rules.
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !use_pending_picker(json_enabled(), rules.is_empty(), interactive) {
        printout(&PendingFirewallOutput {
            network,
            rules: &rules,
            peers: &peers,
        })?;
        return Ok(());
    }

    // Interactive picker: resolve the user's per-rule decisions.
    let Some(resolution) = picker::run(network, &rules, &peers)? else {
        // Ctrl-C: leave the queue untouched.
        return Ok(());
    };
    if resolution.is_empty() {
        println!("  {}", style::faint("no changes"));
        return Ok(());
    }
    match ipc_request(ipc::IpcMessage::FirewallResolveSuggestions {
        network: network.to_string(),
        accept: resolution.accept,
        deny: resolution.deny,
    })
    .await?
    {
        ipc::IpcMessage::Ok { message } => {
            println!("  {} {}", style::check(), style::value(&message));
        }
        other => fail_reply("firewall pending", other),
    }
    Ok(())
}

/// Whether `ray firewall pending` opens the picker. It reads keys from stdin
/// and draws on stdout, so it needs both to be a terminal; colour being off
/// (`NO_COLOR`) is no reason to skip it, and colour being forced on a pipe is
/// no reason to start it.
fn use_pending_picker(json: bool, no_rules: bool, interactive: bool) -> bool {
    !json && !no_rules && interactive
}

/// Parse a `--allow`/`--deny` value into `(peer, proto:ports-list)`.
///
/// The grammar is `PEER:proto:ports`, but the leading `PEER:` is optional: when
/// the value begins with a protocol keyword (`tcp`/`udp`/`icmp`/`any`) the peer
/// defaults to `*` (any peer). So `tcp:22` is read as "tcp/22 from any peer"
/// (the intuitive form) instead of "any port from a peer named `tcp`", which
/// would silently drop on the joiner (unresolvable hostname) and materialize no
/// rule at all, inverting the intent.
pub(crate) fn parse_suggest_token(spec: &str, flag: &str) -> Result<(String, String)> {
    let spec = spec.trim();
    anyhow::ensure!(
        !spec.is_empty(),
        "{flag} expects PEER:proto:ports (e.g. '*:tcp:22'), got an empty value"
    );
    // A leading protocol keyword means the peer was omitted: treat the whole
    // value as the proto:ports list against any peer.
    let first = spec.split(':').next().unwrap_or("");
    if first.parse::<firewall::Protocol>().is_ok() {
        return Ok(("*".to_string(), spec.to_string()));
    }
    let (peer, ports) = spec
        .split_once(':')
        .with_context(|| format!("{flag} expects PEER:proto:ports, got '{spec}'"))?;
    anyhow::ensure!(
        !peer.is_empty() && !ports.is_empty(),
        "{flag} expects PEER:proto:ports, got '{spec}'"
    );
    Ok((peer.to_string(), ports.to_string()))
}

/// `ray firewall suggest`: read the network's current suggestions, merge the
/// requested subject edits, and publish the updated set (coordinator-only).
pub(crate) async fn ipc_firewall_suggest(
    network: &str,
    subject: &str,
    allow: Vec<String>,
    deny: Vec<String>,
) -> Result<()> {
    use ray_proto::HostSuggestions;

    let mut suggestions = match ipc_request(ipc::IpcMessage::FirewallSuggestions {
        network: network.to_string(),
    })
    .await?
    {
        ipc::IpcMessage::FirewallSuggestionsResponse { suggestions } => suggestions,
        other => fail_reply("error", other),
    };

    let entry = suggestions.entry(subject.to_string()).or_default();
    for a in &allow {
        let (peer, ports) = parse_suggest_token(a, "--allow")?;
        firewall::parse_excluded_peers(&peer)?;
        firewall::validate_spec_list(&ports)?;
        entry.allows.insert(peer, ports);
    }
    for d in &deny {
        let (peer, ports) = parse_suggest_token(d, "--deny")?;
        anyhow::ensure!(
            firewall::parse_excluded_peers(&peer)?.is_none(),
            "excluded-peer selector '{peer}' is only valid in allows"
        );
        firewall::validate_spec_list(&ports)?;
        entry.denies.insert(peer, ports);
    }
    // Drop a now-empty subject so removing all of a host's rules clears it.
    if entry == &HostSuggestions::default() {
        suggestions.remove(subject);
    }

    ipc_mutate(ipc::IpcMessage::FirewallSuggest {
        network: network.to_string(),
        suggestions,
    })
    .await
}

/// `ray apply <spec>`: reconcile trusted networks against a deploy spec.
///
/// B2, orchestrator: for each network in the spec, `Create { trusted }` if it
/// isn't active, then publish the spec's `firewall` block as suggestions
/// (idempotent: always replaces the live set). `--prune` limits the published
/// set to subjects present in the spec, dropping any live suggestions for
/// hosts no longer mentioned. Enrolled machines are joined or removed from the
/// per-network membership diff.
///
/// B3, membership diff: expected hosts = union of hostnames in the spec's
/// network firewall block; joined hosts = hostnames from `Status` (this node +
/// peers). Controlled machines are reconciled directly. Other missing hosts get
/// hostname-bound invite commands; `--invite-missing` mints those via IPC.
pub(crate) async fn ipc_apply(
    spec_path: Option<String>,
    prune: bool,
    dry_run: bool,
    invite_missing: bool,
    example: bool,
) -> Result<()> {
    if example {
        print!("{}", apply::EXAMPLE_SPEC);
        return Ok(());
    }
    let Some(spec_path) = spec_path else {
        anyhow::bail!("a spec file path is required (or use --example to print a template)");
    };
    let spec = apply::load(std::path::Path::new(&spec_path))?;
    if spec.networks.is_empty() {
        anyhow::bail!("spec contains no networks");
    }
    // Validate alias identity strings CLI-side (where iroh parsing lives) and
    // canonicalize them so comparison against peer ids is format-insensitive.
    let aliases = canonicalize_aliases(&spec.aliases)?;

    // Fetch live state once: status gives this node's identity, active networks,
    // per-peer identities, and joined hostnames.
    let (self_id, status_networks) = ipc_status_full().await?;
    let self_id = self_id.to_string();
    let managed_machines = ipc_managed_machines_for_apply().await?;
    let active_names: std::collections::HashSet<&str> =
        status_networks.iter().map(|n| n.name.as_str()).collect();

    // Expand groups/aliases against live status into a pure hostname-keyed spec.
    let mut expanded = apply::DeploySpec::default();
    let mut deliveries = Vec::new();
    for (net_name, fw) in &spec.networks {
        // Seed from the network's stored `ray alias` map (already canonical), then
        // let the spec's own `aliases:` override on name conflict. Stored aliases
        // are node-local and never reach the blob.
        let stored_aliases = status_networks
            .iter()
            .find(|n| &n.name == net_name)
            .map(|n| n.aliases.clone())
            .unwrap_or_default();
        let net_aliases = apply::merge_aliases(&stored_aliases, &aliases);
        let resolve = |identity: &str| -> Vec<String> {
            resolve_identity_hosts(&status_networks, net_name, &self_id, identity)
        };
        let current = current_hostnames(&status_networks, net_name)?;
        let (efw, empty_aliases) =
            apply::expand_firewall(fw, &net_aliases, &spec.groups, &resolve, &current)?;
        deliveries.extend(planned_deliveries(net_name, &net_aliases, &empty_aliases));
        for a in empty_aliases {
            eprintln!(
                "{}  {net_name}: alias '{a}' has no joined devices yet; resolves to no hosts",
                style::faint("note:")
            );
        }
        expanded.networks.insert(net_name.clone(), efw);
    }

    if dry_run {
        print!(
            "{}",
            render_apply_dry_run(
                &expanded,
                &status_networks,
                &managed_machines,
                if invite_missing { &deliveries } else { &[] },
            )?
        );
        return Ok(());
    }

    let mut missing_hosts: Vec<(String, String)> = Vec::new(); // (network, hostname)
    let mut removal_failures = false;
    let mut ssh_failures = false;
    let mut network_failures = false;
    let mut invite_failures = false;
    for (net_name, net_firewall) in &expanded.networks {
        let is_active = active_names.contains(net_name.as_str());
        // Create-if-absent (always a closed network).
        if !is_active {
            println!(
                "{} {}: creating closed network",
                style::label("apply"),
                style::bold(net_name),
            );
            if let Err(e) = ipc_apply_create(net_name).await {
                network_failures = true;
                warn_line(format_args!("create failed: {e}"));
                continue;
            }
        } else {
            println!(
                "{} {}: already active",
                style::label("apply"),
                style::bold(net_name)
            );
        }

        // Publish suggestions (idempotent). With --prune, publish exactly the
        // spec's set; without it, merge into the live set (so `apply` never
        // silently drops subjects authored out-of-band - use --prune for that).
        let to_publish = if prune {
            Ok(apply::suggested_firewall(net_firewall))
        } else {
            merge_live_suggestions(ipc_firewall_suggestions_get(net_name).await, net_firewall)
        };
        match to_publish {
            Ok(to_publish) => match ipc_firewall_suggest_set(net_name, to_publish).await {
                Ok(msg) => println!("{}   {msg}", style::faint("→")),
                Err(e) => {
                    network_failures = true;
                    warn_line(format_args!(" suggest failed: {e}"));
                }
            },
            Err(e) => {
                network_failures = true;
                warn_line(format_args!(" suggest skipped: {e:#}"));
            }
        }

        // Reconcile this network's concrete hostnames against both the
        // coordinator roster and each online managed machine's own state.
        let current = current_hostnames(&status_networks, net_name)?;
        let status_network = status_networks
            .iter()
            .find(|network| network.name == *net_name);
        let membership = membership_diff_for_apply(
            net_firewall,
            &current,
            status_network,
            &managed_machines,
            net_name,
        )?;

        let mut active_hosts = current.clone();
        for host in membership.joins {
            if let Some(managed_machine) =
                managed_machine_for_hostname(status_network, &host, &managed_machines)
            {
                let machine = managed_machine.identity.into();
                let network = ipc::NetworkName::new(net_name.clone());
                match ipc_delegated_join_request(&machine, &network, Some(host.clone()), true, true)
                    .await
                {
                    Ok(message) => {
                        active_hosts.insert(host.clone());
                        println!("{}  {message}", style::faint("managed:"));
                    }
                    Err(error) => {
                        warn_line(format_args!(
                            "{net_name}: failed to join managed machine '{host}': {error}"
                        ));
                        missing_hosts.push((net_name.clone(), host.to_string()));
                    }
                }
            } else {
                missing_hosts.push((net_name.clone(), host.to_string()));
            }
        }

        for host in membership.leaves {
            active_hosts.remove(&host);
            let is_local = status_network.and_then(|network| network.my_hostname.as_deref())
                == Some(host.as_ref());
            if is_local {
                continue;
            }
            if let Some(managed_machine) =
                managed_machine_for_hostname(status_network, &host, &managed_machines)
            {
                let machine = managed_machine.identity.into();
                let network = ipc::NetworkName::new(net_name.clone());
                match ipc_delegated_leave_request(&machine, &network).await {
                    Ok(message) => println!("{}  {message}", style::faint("managed:")),
                    Err(error) => {
                        removal_failures = true;
                        warn_line(format_args!(
                            "{net_name}: failed to remove managed machine '{host}': {error}"
                        ));
                    }
                }
            } else {
                let peer = status_network.and_then(|network| {
                    network
                        .peers
                        .iter()
                        .find(|peer| peer.hostname.as_deref() == Some(host.as_ref()))
                });
                if let Some(peer) = peer {
                    let reply = ipc_request(ipc::IpcMessage::Kick {
                        network: net_name.clone(),
                        peer: peer.endpoint_id.to_string(),
                        confirm: true,
                    })
                    .await;
                    match reply_message(
                        reply,
                        &format!("failed to kick '{host}'"),
                        &format!("kick response for '{host}'"),
                    ) {
                        Ok(message) => println!("{}  {message}", style::faint("kicked:")),
                        Err(failure) => {
                            removal_failures = true;
                            warn_line(format_args!("{net_name}: {failure}"));
                        }
                    }
                } else {
                    removal_failures = true;
                    warn_line(format_args!(
                        "{net_name}: host '{host}' is not in the roster and is not controlled"
                    ));
                }
            }
        }

        for host in active_hosts {
            // SSH apply manages remote machines, not the local controller.
            if status_network.and_then(|network| network.my_hostname.as_deref())
                == Some(host.as_ref())
            {
                continue;
            }
            let grants = apply::ssh_grants_for_host(net_firewall, host.as_ref());
            let Some(machine) =
                managed_machine_for_hostname(status_network, &host, &managed_machines)
            else {
                if !grants.is_empty() {
                    ssh_failures = true;
                    warn_line(format_args!(
                        "{net_name}: SSH grants for '{host}' need a controlled machine"
                    ));
                }
                continue;
            };
            let has_grants = !grants.is_empty();
            let request = ipc::IpcMessage::DelegatedSshApply {
                machine: machine.identity,
                network: ipc::NetworkName::new(net_name.clone()),
                grants,
            };
            let reply = ipc_request(request).await;
            match reply_message(
                reply,
                &format!("SSH apply failed on '{host}'"),
                &format!("SSH apply response for '{host}'"),
            ) {
                Ok(message) => {
                    if has_grants {
                        println!("{}  {message}", style::faint("managed:"));
                    }
                }
                Err(failure) => {
                    ssh_failures |= has_grants;
                    warn_line(format_args!("{net_name}: {failure}"));
                }
            }
        }
    }

    // B3, report the membership gap.
    if missing_hosts.is_empty() {
        if removal_failures {
            eprintln!(
                "{} some managed removals remain unresolved",
                style::red("  !")
            );
        } else {
            println!("{}", style::green("All expected hosts have joined."));
        }
    } else {
        println!(
            "\n{} Missing hosts (spec expects them):",
            style::label("diff")
        );
        for (net, host) in &missing_hosts {
            let cmd = format!("ray invite {net} --hostname {host}");
            if invite_missing {
                match ipc_invite_mint(net, Some(host.clone())).await {
                    Ok(code) => println!(
                        "  {}  {}  {}",
                        style::bold(host),
                        cmd,
                        style::faint(&format!("→ {code}"))
                    ),
                    Err(e) => {
                        invite_failures = true;
                        eprintln!(
                            "  {}  {cmd}  {}",
                            style::red(host),
                            style::red(&e.to_string())
                        );
                    }
                }
            } else {
                println!("  {}  {cmd}", style::bold(host));
            }
        }
        if !invite_missing {
            println!(
                "\n{} re-run with --invite-missing to mint these invites.",
                style::faint("tip:")
            );
        }
    }
    let delivery_failures = if invite_missing {
        deliver_invitations(&deliveries).await
    } else {
        if !deliveries.is_empty() {
            println!(
                "\n{} re-run with --invite-missing to invite these aliases privately.",
                style::faint("tip:")
            );
        }
        false
    };
    anyhow::ensure!(
        !network_failures,
        "some networks could not be created or published"
    );
    anyhow::ensure!(!removal_failures, "some members could not be removed");
    anyhow::ensure!(!ssh_failures, "some SSH grants could not be applied");
    anyhow::ensure!(!delivery_failures, "some invitations could not be queued");
    anyhow::ensure!(!invite_failures, "some invites could not be minted");
    Ok(())
}

/// The suggestion set `ray apply` publishes without `--prune`: the live set
/// with the spec's subjects merged over it (spec wins on conflict), so
/// subjects authored out-of-band survive. If the live set cannot be read the
/// merge fails: publishing the spec alone would silently drop those subjects.
fn merge_live_suggestions(
    live: Result<ray_proto::SuggestedFirewall>,
    spec: &apply::DeployNetwork,
) -> Result<ray_proto::SuggestedFirewall> {
    let mut live = live.context("reading the live suggestions to merge into")?;
    live.extend(apply::suggested_firewall(spec));
    Ok(live)
}

/// One private invitation planned by `ray apply --invite-missing`.
#[derive(Debug, PartialEq, Eq)]
struct PlannedDelivery {
    network: ipc::NetworkName,
    recipient: EndpointId,
}

/// Aliases with no joined device in `network`, as invitations. The values went
/// through `canonicalize_aliases`, so one that does not parse is skipped.
fn planned_deliveries(
    network: &str,
    aliases: &std::collections::BTreeMap<String, String>,
    empty_aliases: &[String],
) -> Vec<PlannedDelivery> {
    let mut recipients: Vec<EndpointId> = empty_aliases
        .iter()
        .filter_map(|name| aliases.get(name)?.parse().ok())
        .collect();
    recipients.sort();
    recipients.dedup();
    recipients
        .into_iter()
        .map(|recipient| PlannedDelivery {
            network: ipc::NetworkName::new(network.to_string()),
            recipient,
        })
        .collect()
}

/// Send every planned invitation at once; each can wait out a dial. A queued
/// delivery is success. Returns whether any request failed outright.
async fn deliver_invitations(deliveries: &[PlannedDelivery]) -> bool {
    if deliveries.is_empty() {
        return false;
    }
    println!("\n{} Private invitations:", style::label("invite"));
    let replies = futures::future::join_all(deliveries.iter().map(|delivery| {
        ipc_request(ipc::IpcMessage::InviteDeliver {
            network: delivery.network.clone(),
            recipient: delivery.recipient,
        })
    }))
    .await;
    let mut failed = false;
    for (delivery, reply) in deliveries.iter().zip(replies) {
        match reply {
            Ok(ipc::IpcMessage::Ok { message }) => {
                println!("  {}: {message}", delivery.network)
            }
            Ok(ipc::IpcMessage::Error { message }) => {
                failed = true;
                eprintln!(
                    "{}  {}: {}: {message}",
                    style::red("  !"),
                    delivery.network,
                    delivery.recipient.fmt_short()
                );
            }
            Ok(other) => {
                failed = true;
                eprintln!(
                    "{}  {}: unexpected invitation response: {other:?}",
                    style::red("  !"),
                    delivery.network
                );
            }
            Err(error) => {
                failed = true;
                eprintln!(
                    "{}  {}: invitation request failed: {error}",
                    style::red("  !"),
                    delivery.network
                );
            }
        }
    }
    failed
}

/// The `Ok` message of a reply, or the failure text: `failed` introduces a
/// daemon error or transport failure, `what` names the request in the text for
/// a reply of the wrong kind ("unexpected {what}: ...").
fn reply_message(
    reply: Result<ipc::IpcMessage>,
    failed: &str,
    what: &str,
) -> std::result::Result<String, String> {
    match reply {
        Ok(ipc::IpcMessage::Ok { message }) => Ok(message),
        Ok(ipc::IpcMessage::Error { message }) => Err(format!("{failed}: {message}")),
        Ok(other) => Err(format!("unexpected {what}: {other:?}")),
        Err(error) => Err(format!("{failed}: {error}")),
    }
}

/// A red `!` line on stderr.
fn warn_line(message: impl std::fmt::Display) {
    eprintln!("{}  {message}", style::red("  !"));
}

/// The hostnames joined to `network`, as validated machine hostnames.
fn current_hostnames(
    networks: &[ipc::NetworkStatus],
    network: &str,
) -> Result<HashSet<ipc::MachineHostname>> {
    Ok(joined_hostnames(networks, network)
        .into_iter()
        .map(|hostname| hostname.parse())
        .collect::<std::result::Result<_, _>>()?)
}

/// The dry-run report. Sends nothing: no join, leave, or invitation.
fn render_apply_dry_run(
    expanded: &apply::DeploySpec,
    networks: &[ipc::NetworkStatus],
    machines: &[ipc::ManagedMachineInfo],
    deliveries: &[PlannedDelivery],
) -> Result<String> {
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(out, "{}", style::bold("Spec (expanded):"))?;
    let yaml = apply::to_yaml(expanded)?;
    out.push_str(&yaml);
    if !yaml.ends_with('\n') {
        out.push('\n');
    }
    writeln!(out, "{}", style::bold("Membership diff:"))?;
    let mut changes = 0usize;
    for (network_name, firewall) in &expanded.networks {
        let current = current_hostnames(networks, network_name)?;
        let status_network = networks
            .iter()
            .find(|network| network.name == *network_name);
        let membership =
            membership_diff_for_apply(firewall, &current, status_network, machines, network_name)?;
        for hostname in membership.joins {
            changes += 1;
            writeln!(out, "  join   {hostname} to {network_name}")?;
        }
        let local_hostname = status_network.and_then(|network| network.my_hostname.as_deref());
        for hostname in membership.leaves {
            if local_hostname == Some(hostname.as_ref()) {
                continue;
            }
            changes += 1;
            writeln!(out, "  leave  {hostname} from {network_name}")?;
        }
    }
    for delivery in deliveries {
        changes += 1;
        writeln!(
            out,
            "  invite {} to {} (private; queued if offline)",
            delivery.recipient, delivery.network
        )?;
    }
    if changes == 0 {
        writeln!(out, "  no membership changes")?;
    }
    writeln!(out, "{}", style::faint("(dry-run; no changes applied)"))?;
    Ok(out)
}

fn managed_machine_for_hostname<'a>(
    network: Option<&ipc::NetworkStatus>,
    hostname: &ipc::MachineHostname,
    managed_machines: &'a [ipc::ManagedMachineInfo],
) -> Option<&'a ipc::ManagedMachineInfo> {
    if let Some(network) = network {
        if network.my_hostname.as_deref() == Some(hostname.as_ref()) {
            return None;
        }
        if let Some(peer) = network
            .peers
            .iter()
            .find(|peer| peer.hostname.as_deref() == Some(hostname.as_ref()))
        {
            return managed_machines
                .iter()
                .find(|machine| machine.identity == peer.endpoint_id);
        }
    }
    managed_machines
        .iter()
        .find(|machine| machine.hostname == *hostname)
}

fn managed_machine_has_network(machine: &ipc::ManagedMachineInfo, network: &str) -> bool {
    machine
        .networks
        .iter()
        .any(|active| active.as_ref() == network)
}

fn membership_diff_for_apply(
    firewall: &apply::DeployNetwork,
    current: &HashSet<ipc::MachineHostname>,
    status_network: Option<&ipc::NetworkStatus>,
    managed_machines: &[ipc::ManagedMachineInfo],
    network: &str,
) -> Result<apply::MembershipDiff> {
    let mut diff = apply::membership_diff(firewall, current)?;
    let desired: HashSet<ipc::MachineHostname> = apply::expected_hosts_for_network(firewall)
        .into_iter()
        .map(|hostname| hostname.parse())
        .collect::<std::result::Result<_, _>>()?;

    for machine in managed_machines
        .iter()
        .filter(|machine| machine.state == ipc::ManagedMachineState::Online)
    {
        let hostname = status_network
            .and_then(|status| {
                status
                    .peers
                    .iter()
                    .find(|peer| peer.endpoint_id == machine.identity)
                    .and_then(|peer| peer.hostname.as_deref())
            })
            .unwrap_or(machine.hostname.as_ref())
            .parse::<ipc::MachineHostname>()?;
        let active = managed_machine_has_network(machine, network);
        if desired.contains(&hostname) && !active && !diff.joins.contains(&hostname) {
            diff.joins.push(hostname);
        } else if !desired.contains(&hostname) && active && !diff.leaves.contains(&hostname) {
            diff.leaves.push(hostname);
        }
    }
    diff.joins.sort();
    diff.leaves.sort();
    Ok(diff)
}

async fn ipc_managed_machines_for_apply() -> Result<Vec<ipc::ManagedMachineInfo>> {
    match ipc_request(ipc::IpcMessage::ManagedMachines { probe: true }).await? {
        ipc::IpcMessage::ManagedMachinesResponse { machines } => Ok(machines),
        ipc::IpcMessage::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!("unexpected managed-machines response: {other:?}"),
    }
}

/// Joined hostnames on `network` (this node's hostname + every peer's hostname).
pub(crate) fn joined_hostnames(networks: &[ipc::NetworkStatus], network: &str) -> Vec<String> {
    let Some(net) = networks.iter().find(|n| n.name == network) else {
        return Vec::new();
    };
    let mut hosts: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(h) = &net.my_hostname {
        hosts.insert(h.clone());
    }
    for p in &net.peers {
        if let Some(h) = &p.hostname {
            hosts.insert(h.clone());
        }
    }
    hosts.into_iter().collect()
}

#[derive(Debug, serde::Serialize)]
struct HostIdentityMatch<'a> {
    network: &'a str,
    hostname: &'a str,
    identity: EndpointId,
    paired: bool,
}

#[derive(serde::Serialize)]
#[serde(transparent)]
struct IdentityMatchesOutput<'a, 'b> {
    json: serde_json::Value,
    #[serde(skip)]
    matches: &'a [HostIdentityMatch<'b>],
}

impl DisplayOut for IdentityMatchesOutput<'_, '_> {
    fn print_human(&self) {
        println!("{}", identity_matches_text(self.matches));
    }
}

/// Search joined hostnames, optionally restricted to one network.
fn host_identity_matches<'a>(
    networks: &'a [ipc::NetworkStatus],
    self_id: &EndpointId,
    hostname: &'a str,
    network: Option<&str>,
) -> Result<Vec<HostIdentityMatch<'a>>> {
    if let Some(network) = network
        && !networks.iter().any(|net| net.name == network)
    {
        anyhow::bail!("network '{network}' not found (is it active?)");
    }
    let mut matches: Vec<_> = networks
        .iter()
        .filter(|net| network.is_none_or(|name| net.name == name))
        .filter_map(|net| {
            let (identity, paired) = resolve_host_identity(net, self_id, hostname)?;
            Some(HostIdentityMatch {
                network: &net.name,
                hostname,
                identity,
                paired,
            })
        })
        .collect();
    if matches.is_empty() {
        if let Some(network) = network {
            anyhow::bail!("host '{hostname}' is not currently joined on '{network}'");
        }
        anyhow::bail!("host '{hostname}' is not currently joined on any network");
    }
    matches.sort_by(|a, b| a.network.cmp(b.network));
    Ok(matches)
}

fn identity_matches_text(matches: &[HostIdentityMatch<'_>]) -> String {
    let Some(first) = matches.first() else {
        return String::new();
    };
    if matches.iter().all(|m| m.identity == first.identity) {
        return first.identity.to_string();
    }
    let rows = matches
        .iter()
        .map(|m| {
            let identity = m.identity.to_string();
            vec![
                layout::Cell::new(m.network, style::value(m.network)),
                layout::Cell::new(m.hostname, style::value(m.hostname)),
                layout::Cell::new(identity.clone(), style::rose(&identity)),
            ]
        })
        .collect();
    table(&["network", "name", "identity"], rows, 2)
}

/// JSON retains each matching network, even when identities are equal.
fn identity_matches_json(matches: &[HostIdentityMatch<'_>]) -> serde_json::Value {
    if let [single] = matches {
        serde_json::json!(single)
    } else {
        serde_json::json!(matches)
    }
}

pub(crate) async fn cmd_identityof(peer: &str, hostname: Option<&str>) -> Result<()> {
    let (self_id, networks) = ipc_status_full().await?;
    let network = hostname.map(|_| peer);
    let matches = host_identity_matches(&networks, &self_id, hostname.unwrap_or(peer), network)?;
    printout(&IdentityMatchesOutput {
        json: identity_matches_json(&matches),
        matches: &matches,
    })
}

/// Resolve a joined hostname or local alias to `(identity, paired)` on one
/// network: self matches by device identity; a peer prefers its user identity
/// when paired, else its device endpoint id; local aliases resolve directly to
/// their stored identity. Shared by `ray identityof` and `ray alias set`.
pub(crate) fn resolve_host_identity(
    net: &ipc::NetworkStatus,
    self_id: &EndpointId,
    hostname: &str,
) -> Option<(EndpointId, bool)> {
    if net.my_hostname.as_deref() == Some(hostname) {
        Some((*self_id, false))
    } else if let Some(peer) = net
        .peers
        .iter()
        .find(|p| p.hostname.as_deref() == Some(hostname))
    {
        Some(match peer.user_identity {
            Some(u) => (u, true),
            None => (peer.endpoint_id, false),
        })
    } else if let Some(aliased) = net.aliases.get(hostname)
        && let Ok(id) = aliased.parse::<EndpointId>()
    {
        let paired = net.peers.iter().any(|p| p.user_identity == Some(id));
        Some((id, paired))
    } else {
        None
    }
}

/// Fetch live status: this node's own device identity
/// plus every network's roster. The identity is needed to resolve an alias that
/// names the coordinator itself.
pub(crate) async fn ipc_status_full() -> Result<(EndpointId, Vec<ipc::NetworkStatus>)> {
    match ipc_request(ipc::IpcMessage::Status).await? {
        ipc::IpcMessage::StatusResponse(NodeStatus {
            endpoint_id,
            networks,
            ..
        }) => Ok((endpoint_id, networks)),
        other => anyhow::bail!("unexpected status response: {other:?}"),
    }
}

/// Parse and canonicalize each alias's identity value (`name -> identity`),
/// erroring on a value that isn't a valid identity so a typo fails fast instead
/// of silently resolving to nothing.
fn canonicalize_aliases(
    aliases: &std::collections::BTreeMap<String, String>,
) -> Result<std::collections::BTreeMap<String, String>> {
    aliases
        .iter()
        .map(|(name, id)| {
            let parsed = id.parse::<iroh::EndpointId>().map_err(|_| {
                anyhow::anyhow!(
                    "alias '{name}' has an invalid identity '{id}' (copy it from `ray identityof <host>`)"
                )
            })?;
            Ok((name.clone(), parsed.to_string()))
        })
        .collect()
}

/// Collect the hostnames currently joined for `identity` in `network`: every
/// peer whose device or user identity matches, plus this node itself when the
/// alias names the coordinator's own device. Returns sorted, unique hostnames.
fn resolve_identity_hosts(
    networks: &[ipc::NetworkStatus],
    network: &str,
    self_id: &str,
    identity: &str,
) -> Vec<String> {
    let Some(net) = networks.iter().find(|n| n.name == network) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    if self_id == identity
        && let Some(h) = &net.my_hostname
    {
        out.push(h.clone());
    }
    for p in &net.peers {
        let dev = p.endpoint_id.to_string();
        let usr = p.user_identity.map(|u| u.to_string());
        if (dev == identity || usr.as_deref() == Some(identity))
            && let Some(h) = &p.hostname
        {
            out.push(h.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub(crate) async fn ipc_apply_create(name: &str) -> Result<()> {
    match ipc_request(ipc::IpcMessage::Create {
        mode: ray_proto::GroupMode::Restricted,
        name: Some(name.to_string()),
        hostname: None,
        transport: None,
    })
    .await?
    {
        ipc::IpcMessage::Created { name: n, .. } => {
            println!("{}   created '{n}'", style::faint("→"));
            Ok(())
        }
        ipc::IpcMessage::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!("unexpected create response: {other:?}"),
    }
}

pub(crate) async fn ipc_firewall_suggestions_get(
    network: &str,
) -> Result<ray_proto::SuggestedFirewall> {
    match ipc_request(ipc::IpcMessage::FirewallSuggestions {
        network: network.to_string(),
    })
    .await?
    {
        ipc::IpcMessage::FirewallSuggestionsResponse { suggestions } => Ok(suggestions),
        ipc::IpcMessage::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!("unexpected suggestions response: {other:?}"),
    }
}

pub(crate) async fn ipc_firewall_suggest_set(
    network: &str,
    suggestions: ray_proto::SuggestedFirewall,
) -> Result<String> {
    match ipc_request(ipc::IpcMessage::FirewallSuggest {
        network: network.to_string(),
        suggestions,
    })
    .await?
    {
        ipc::IpcMessage::Ok { message } => Ok(message),
        ipc::IpcMessage::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!("unexpected suggest response: {other:?}"),
    }
}

pub(crate) async fn ipc_invite_mint(network: &str, hostname: Option<String>) -> Result<String> {
    match ipc_request(ipc::IpcMessage::InviteCreate {
        network: network.to_string(),
        expires_secs: 7 * 24 * 3600,
        hostname,
        reusable: false,
    })
    .await?
    {
        ipc::IpcMessage::InviteCreated { code, .. } => Ok(code),
        ipc::IpcMessage::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!("unexpected invite response: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alias_spec() -> (apply::DeploySpec, EndpointId) {
        let invited = iroh::SecretKey::from([51; 32]).public();
        let spec: apply::DeploySpec = serde_yml::from_str(&format!(
            r#"
aliases:
  bob: {invited}
  alice: {invited}
networks:
  n:
    server:
      allows:
        bob: tcp:12345
"#
        ))
        .unwrap();
        (spec, invited)
    }

    #[test]
    fn pending_picker_needs_a_terminal_not_colour() {
        assert!(use_pending_picker(false, false, true));
        assert!(!use_pending_picker(false, false, false));
        assert!(!use_pending_picker(true, false, true));
        assert!(!use_pending_picker(false, true, true));
    }

    /// Without `--prune`, a failed read of the live set must stop the publish
    /// rather than replace the live set with the spec alone.
    #[test]
    fn merge_fails_when_live_suggestions_cannot_be_read() {
        let spec: apply::DeployNetwork =
            serde_yml::from_str("server:\n  allows:\n    bob: tcp:22\n").unwrap();
        assert!(merge_live_suggestions(Err(anyhow::anyhow!("daemon down")), &spec).is_err());

        let mut live = ray_proto::SuggestedFirewall::new();
        live.insert(
            "other".into(),
            ray_proto::policy::HostSuggestions {
                allows: [("*".to_string(), "icmp".to_string())].into(),
                denies: Default::default(),
            },
        );
        let merged = merge_live_suggestions(Ok(live), &spec).unwrap();
        assert!(merged.contains_key("other"));
        assert_eq!(merged["server"].allows["bob"], "tcp:22");
    }

    #[test]
    fn deliveries_are_planned_only_for_empty_aliases() {
        let (spec, invited) = alias_spec();
        let aliases = canonicalize_aliases(&spec.aliases).unwrap();
        let empty = vec!["bob".to_string(), "alice".to_string()];
        assert_eq!(
            planned_deliveries("n", &aliases, &empty),
            [PlannedDelivery {
                network: ipc::NetworkName::new("n".into()),
                recipient: invited,
            }]
        );
        assert!(planned_deliveries("n", &aliases, &[]).is_empty());
        assert!(planned_deliveries("n", &aliases, &["unknown".into()]).is_empty());
    }

    #[test]
    fn dry_run_lists_deliveries_and_sends_nothing() {
        let (spec, invited) = alias_spec();
        let aliases = canonicalize_aliases(&spec.aliases).unwrap();
        let (firewall, empty) = apply::expand_firewall(
            &spec.networks["n"],
            &aliases,
            &spec.groups,
            &|_| Vec::new(),
            &HashSet::new(),
        )
        .unwrap();
        let mut expanded = apply::DeploySpec::default();
        expanded.networks.insert("n".into(), firewall);
        let deliveries = planned_deliveries("n", &aliases, &empty);
        let preview = render_apply_dry_run(&expanded, &[], &[], &deliveries).unwrap();
        assert!(preview.contains(&format!("invite {invited} to n")));
        assert!(preview.contains("no changes applied"));
        let without_flag = render_apply_dry_run(&expanded, &[], &[], &[]).unwrap();
        assert!(!without_flag.contains("invite "));
    }

    #[test]
    fn dry_run_has_no_blank_line_before_the_membership_heading() {
        let (spec, _) = alias_spec();
        let mut expanded = apply::DeploySpec::default();
        expanded
            .networks
            .insert("n".into(), spec.networks["n"].clone());
        let preview = render_apply_dry_run(&expanded, &[], &[], &[]).unwrap();
        let heading = preview.find("Membership diff:").unwrap();
        assert!(preview[..heading].ends_with('\n'));
        assert!(!preview[..heading].ends_with("\n\n"));
    }

    /// `IpcMessage` has no `PartialEq` (it carries wire types that don't want
    /// one), so compare the settings-key mapping as a tuple.
    fn config_set_of(action: FirewallAction) -> (NodeKey, String) {
        match to_ipc(action).unwrap() {
            ipc::IpcMessage::ConfigSet {
                key,
                value,
                replace,
            } => {
                assert!(!replace, "a toggle never replaces a list");
                (key, value)
            }
            other => panic!("expected ConfigSet, got {other:?}"),
        }
    }

    /// The single-value toggles must land on settings keys, not on bespoke IPC
    /// variants, and must pass the user's word through unparsed so the daemon's
    /// registry is the only place that decides what `on` means.
    #[test]
    fn firewall_subcommands_map_onto_the_settings_keys() {
        assert_eq!(
            config_set_of(FirewallAction::Off),
            (NodeKey::Firewall(FirewallKey::Enabled), "off".to_string())
        );
        assert_eq!(
            config_set_of(FirewallAction::On),
            (NodeKey::Firewall(FirewallKey::Enabled), "on".to_string())
        );
        assert_eq!(
            config_set_of(FirewallAction::Default {
                action: "deny".into()
            }),
            (
                NodeKey::Firewall(FirewallKey::DefaultIn),
                "deny".to_string()
            )
        );
        assert_eq!(
            config_set_of(FirewallAction::Reject { state: "on".into() }),
            (NodeKey::Firewall(FirewallKey::Reject), "on".to_string())
        );

        // Auto-accept is per-network, so it takes the network-scoped variant.
        match to_ipc(FirewallAction::AutoAccept {
            network: "gaming".into(),
            state: Some("off".into()),
        })
        .unwrap()
        {
            ipc::IpcMessage::NetConfigSet {
                network,
                key,
                value,
            } => {
                assert_eq!(network, "gaming");
                assert_eq!(key, NetworkKey::AutoAcceptFirewall);
                assert_eq!(value, "off");
            }
            other => panic!("expected NetConfigSet, got {other:?}"),
        }
        match to_ipc(FirewallAction::AutoAccept {
            network: "gaming".into(),
            state: None,
        })
        .unwrap()
        {
            ipc::IpcMessage::NetConfigGet { network, key } => {
                assert_eq!(network, "gaming");
                assert_eq!(key, Some(NetworkKey::AutoAcceptFirewall));
            }
            other => panic!("expected NetConfigGet, got {other:?}"),
        }
    }

    /// A bad toggle word must still fail the command (exit 1, not a printed
    /// daemon error and exit 0) and must fail with the wording these commands
    /// have always used, which is not the settings registry's wording.
    #[test]
    fn a_bad_toggle_word_fails_with_the_original_message() {
        let err = to_ipc(FirewallAction::Reject {
            state: "maybe".into(),
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "expected `on` or `off`, got 'maybe'");

        let err = to_ipc(FirewallAction::AutoAccept {
            network: "gaming".into(),
            state: Some("maybe".into()),
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "expected `on` or `off`, got 'maybe'");

        // `firewall default` parses an allow/deny word, with its own message.
        let err = to_ipc(FirewallAction::Default {
            action: "maybe".into(),
        })
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid action 'maybe' (expected 'allow' or 'deny')"
        );
    }

    /// `firewall test` parses its packet and direction here, so a malformed one
    /// fails the command before the daemon is asked.
    #[test]
    fn firewall_test_maps_onto_its_request() {
        let test = |spec: &str, direction: &str| {
            to_ipc(FirewallAction::Test {
                peer: "laptop".into(),
                spec: spec.into(),
                direction: direction.into(),
                network: Some("home".into()),
            })
        };
        match test("udp:53", "out").unwrap() {
            ipc::IpcMessage::FirewallTest {
                peer,
                direction,
                protocol,
                port,
                network,
            } => {
                assert_eq!(peer, "laptop");
                assert_eq!(direction, firewall::Direction::Out);
                assert_eq!(protocol, firewall::Protocol::Udp);
                assert_eq!(port, Some(53));
                assert_eq!(network.as_deref(), Some("home"));
            }
            other => panic!("expected FirewallTest, got {other:?}"),
        }
        assert!(test("tcp:80-443", "in").is_err());
        assert!(test("any", "in").is_err());
        assert!(test("tcp:22", "sideways").is_err());
    }

    /// `ray firewall ssh on|off` must go through the `ssh` key, which is the
    /// only path that also seeds the configured port's passthrough and starts the listener.
    #[test]
    fn ssh_toggle_maps_onto_the_ssh_key() {
        for (action, want) in [(SshAction::On, "on"), (SshAction::Off, "off")] {
            match ssh_to_ipc(action) {
                ipc::IpcMessage::ConfigSet { key, value, .. } => {
                    assert_eq!(key, NodeKey::Global(GlobalKey::Ssh));
                    assert_eq!(value, want);
                }
                other => panic!("expected ConfigSet, got {other:?}"),
            }
        }
    }

    fn peer(hostname: &str, user: Option<iroh::EndpointId>) -> ipc::PeerStatus {
        ipc::PeerStatus {
            endpoint_id: iroh::SecretKey::generate().public(),
            ipv6: "200::2".parse().unwrap(),
            hostname: Some(hostname.to_string()),
            user_identity: user,
            is_own_device: false,
            incompatible: false,
            connection: None,
            rtt_high: false,
            state: ipc::PeerState::Idle,
            exit_node: false,
            exit_in_use: false,
            is_coordinator: false,
        }
    }

    fn net(my_hostname: Option<&str>, peers: Vec<ipc::PeerStatus>) -> ipc::NetworkStatus {
        ipc::NetworkStatus {
            name: "n".to_string(),
            role: ipc::NetworkRole::Member,
            mode: None,
            my_ipv6: "200::1".parse().unwrap(),
            my_hostname: my_hostname.map(|s| s.to_string()),
            network_key: None,
            member_count: 0,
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

    #[test]
    fn firewall_peer_names_respect_network_scope_and_shared_users() {
        let self_id = iroh::SecretKey::generate().public();
        let user_id = iroh::SecretKey::generate().public();
        let first = peer("build-box", Some(user_id));
        let mut other = first.clone();
        other.hostname = Some("other-name".into());
        let mut other_network = net(None, vec![other]);
        other_network.name = "other-network".into();
        let networks = [
            net(
                Some("coordinator"),
                vec![first.clone(), peer("gpu-box", Some(user_id))],
            ),
            other_network,
        ];
        let mut rule = ipc::FirewallRuleView {
            direction: firewall::Direction::In,
            action: firewall::Action::Allow,
            protocol: firewall::Protocol::Any,
            port: "*".into(),
            peer: first.endpoint_id.fmt_short().to_string(),
            network: "n".into(),
            suggested_by: None,
        };
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), "build-box");
        rule.network = "other-network".into();
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), "other-name");
        rule.network = "missing-network".into();
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), rule.peer);
        rule.network = "n".into();
        rule.peer = user_id.fmt_short().to_string();
        assert_eq!(
            firewall_peer_name(&rule, &self_id, &networks),
            "build-box, gpu-box"
        );
        rule.peer = self_id.fmt_short().to_string();
        assert_eq!(
            firewall_peer_name(&rule, &self_id, &networks),
            "coordinator"
        );
        for peer in ["any", "any except build-box", "unknown-id"] {
            rule.peer = peer.into();
            assert_eq!(firewall_peer_name(&rule, &self_id, &networks), peer);
        }
    }

    #[test]
    fn firewall_peer_names_use_local_aliases() {
        let self_id = iroh::SecretKey::generate().public();
        let user_id = iroh::SecretKey::generate().public();
        let offline_id = iroh::SecretKey::generate().public();
        let mut n = net(
            Some("coordinator"),
            vec![
                peer("build-box", Some(user_id)),
                peer("gpu-box", Some(user_id)),
            ],
        );
        n.aliases.insert("alice".into(), user_id.to_string());
        n.aliases.insert("backup".into(), offline_id.to_string());
        let networks = [n];
        let mut rule = ipc::FirewallRuleView {
            direction: firewall::Direction::In,
            action: firewall::Action::Allow,
            protocol: firewall::Protocol::Tcp,
            port: "22".into(),
            peer: user_id.fmt_short().to_string(),
            network: "n".into(),
            suggested_by: None,
        };
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), "alice");
        rule.peer = offline_id.fmt_short().to_string();
        assert_eq!(firewall_peer_name(&rule, &self_id, &networks), "backup");
    }

    #[test]
    fn render_pending_rules_includes_collapsed_summary_and_numbered_rows() {
        style::set_plain(true);
        let rules = [
            ipc::FirewallRuleView {
                direction: firewall::Direction::In,
                action: firewall::Action::Allow,
                protocol: firewall::Protocol::Tcp,
                port: "8080".into(),
                peer: "aaa".into(),
                network: "work".into(),
                suggested_by: Some("work".into()),
            },
            ipc::FirewallRuleView {
                direction: firewall::Direction::In,
                action: firewall::Action::Allow,
                protocol: firewall::Protocol::Tcp,
                port: "1234".into(),
                peer: "aaa".into(),
                network: "work".into(),
                suggested_by: Some("work".into()),
            },
        ];
        let peers = [
            term_firewall::PeerDisplay::from_resolved("aaa", Some("build-box")),
            term_firewall::PeerDisplay::from_resolved("aaa", Some("build-box")),
        ];
        let out = render_pending_rules("work", &rules, &peers);
        assert!(out.contains("work suggests 2 firewall rules"));
        assert!(out.contains("allow tcp traffic on ports 8080, 1234 from build-box in work"));
        assert!(out.contains("0  allow  tcp traffic  on port 8080  from build-box (aaa)  in work"));
        assert!(out.contains("1  allow  tcp traffic  on port 1234  from build-box (aaa)  in work"));
    }

    #[test]
    fn resolve_self_hostname_returns_self_id() {
        let n = net(Some("me"), vec![]);
        let self_id = iroh::SecretKey::generate().public();
        let got = resolve_host_identity(&n, &self_id, "me");
        assert_eq!(got, Some((self_id, false)));
    }

    #[test]
    fn resolve_paired_peer_prefers_user_identity() {
        let user = iroh::SecretKey::generate().public();
        let n = net(Some("me"), vec![peer("alice", Some(user))]);
        let got = resolve_host_identity(&n, &iroh::SecretKey::generate().public(), "alice");
        assert_eq!(got, Some((user, true)));
    }

    #[test]
    fn resolve_unpaired_peer_uses_endpoint_id() {
        let p = peer("bob", None);
        let want = p.endpoint_id;
        let n = net(Some("me"), vec![p]);
        let got = resolve_host_identity(&n, &iroh::SecretKey::generate().public(), "bob");
        assert_eq!(got, Some((want, false)));
    }

    #[test]
    fn resolve_unknown_hostname_is_none() {
        let n = net(Some("me"), vec![peer("alice", None)]);
        assert_eq!(
            resolve_host_identity(&n, &iroh::SecretKey::generate().public(), "ghost"),
            None
        );
    }

    #[test]
    fn identityof_lists_conflicting_names_with_full_identities() {
        let self_id = iroh::SecretKey::generate().public();
        let remote = peer("build-box", None);
        let remote_id = remote.endpoint_id;
        let mut first = net(None, vec![remote]);
        first.name = "network-b".into();
        let mut second = net(Some("build-box"), vec![]);
        second.name = "network-a".into();
        let networks = [first, second];
        let matches = host_identity_matches(&networks, &self_id, "build-box", None).unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].network, "network-a");
        assert_eq!(matches[0].identity, self_id);
        assert_eq!(matches[1].identity, remote_id);
        let output = identity_matches_text(&matches);
        for value in [
            "network",
            "name",
            "identity",
            "network-a",
            "network-b",
            "build-box",
        ] {
            assert!(output.contains(value), "missing {value}: {output}");
        }
        assert!(output.contains(&self_id.to_string()));
        assert!(output.contains(&remote_id.to_string()));
        let json = identity_matches_json(&matches);
        assert_eq!(json.as_array().unwrap().len(), 2);
        assert_eq!(json[0]["network"], "network-a");
        assert_eq!(json[1]["identity"], remote_id.to_string());

        let scoped =
            host_identity_matches(&networks, &self_id, "build-box", Some("network-b")).unwrap();
        assert_eq!(identity_matches_text(&scoped), remote_id.to_string());
        let json = identity_matches_json(&scoped);
        assert_eq!(json["network"], "network-b");
        assert_eq!(json["hostname"], "build-box");
        assert_eq!(json["identity"], remote_id.to_string());
        assert_eq!(json["paired"], false);
    }

    #[test]
    fn identityof_prints_shared_user_identity_once_across_networks() {
        let user = iroh::SecretKey::generate().public();
        let mut first = net(None, vec![peer("build-box", Some(user))]);
        first.name = "network-a".into();
        let mut second = net(None, vec![peer("build-box", Some(user))]);
        second.name = "network-b".into();
        let networks = [first, second];
        let matches = host_identity_matches(&networks, &user, "build-box", None).unwrap();
        assert_eq!(identity_matches_text(&matches), user.to_string());
        let json = identity_matches_json(&matches);
        assert_eq!(json.as_array().unwrap().len(), 2);
        assert_eq!(json[0]["paired"], true);
        assert_eq!(json[1]["identity"], user.to_string());
    }

    #[test]
    fn identityof_reports_missing_hosts_and_networks() {
        let self_id = iroh::SecretKey::generate().public();
        let networks = [net(None, vec![peer("build-box", None)])];
        for networks in [&networks[..], &[]] {
            let error =
                host_identity_matches(networks, &self_id, "missing-host", None).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("not currently joined on any network")
            );
        }
        let error =
            host_identity_matches(&networks, &self_id, "build-box", Some("missing-network"))
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("network 'missing-network' not found")
        );
        let error =
            host_identity_matches(&networks, &self_id, "missing-host", Some("n")).unwrap_err();
        assert!(error.to_string().contains("not currently joined on 'n'"));
    }

    #[test]
    fn identityof_resolves_local_aliases() {
        let self_id = iroh::SecretKey::generate().public();
        let user_id = iroh::SecretKey::generate().public();
        let remote = peer("laptop", Some(user_id));
        let mut n = net(Some("coord"), vec![remote]);
        n.aliases.insert("alice".into(), user_id.to_string());
        let offline_id = iroh::SecretKey::generate().public();
        n.aliases.insert("offline".into(), offline_id.to_string());
        // A real joined hostname takes precedence over an alias of the same name.
        n.aliases.insert("laptop".into(), offline_id.to_string());

        let networks = [n];
        let matched = host_identity_matches(&networks, &self_id, "alice", None).unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].identity, user_id);
        assert!(matched[0].paired);

        let scoped = host_identity_matches(&networks, &self_id, "offline", Some("n")).unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].identity, offline_id);
        assert!(!scoped[0].paired);

        let host_wins = host_identity_matches(&networks, &self_id, "laptop", Some("n")).unwrap();
        assert_eq!(host_wins[0].identity, user_id);
    }

    #[test]
    fn managed_machine_matches_network_hostname_by_endpoint_identity() {
        let identity = iroh::SecretKey::generate().public();
        let unrelated_identity = iroh::SecretKey::generate().public();
        let mut roster_peer = peer("web", None);
        roster_peer.endpoint_id = identity;
        let network = net(Some("controller"), vec![roster_peer]);
        let machines = vec![
            ipc::ManagedMachineInfo {
                identity: unrelated_identity,
                hostname: "web".parse().unwrap(),
                enrolled_at: ipc::UnixTimestampSecs::from_secs(100),
                last_seen: None,
                state: ipc::ManagedMachineState::Unknown,
                networks: Vec::new(),
            },
            ipc::ManagedMachineInfo {
                identity,
                hostname: "build-box".parse().unwrap(),
                enrolled_at: ipc::UnixTimestampSecs::from_secs(100),
                last_seen: None,
                state: ipc::ManagedMachineState::Unknown,
                networks: Vec::new(),
            },
        ];
        let hostname = "web".parse().unwrap();

        let machine = managed_machine_for_hostname(Some(&network), &hostname, &machines).unwrap();

        assert_eq!(machine.identity, identity);
        assert_eq!(machine.hostname.as_ref(), "build-box");
        assert!(managed_machine_for_hostname(Some(&network), &hostname, &machines[..1]).is_none());
    }

    #[test]
    fn online_managed_machine_missing_network_is_rejoined() {
        let identity = iroh::SecretKey::generate().public();
        let mut roster_peer = peer("web", None);
        roster_peer.endpoint_id = identity;
        let network = net(Some("controller"), vec![roster_peer]);
        let machine = ipc::ManagedMachineInfo {
            identity,
            hostname: "web".parse().unwrap(),
            enrolled_at: ipc::UnixTimestampSecs::from_secs(100),
            last_seen: None,
            state: ipc::ManagedMachineState::Online,
            networks: vec![ipc::NetworkName::new("other".to_string())],
        };
        let host: ipc::MachineHostname = "web".parse().unwrap();
        let current = HashSet::from([host.clone()]);
        let firewall = [("web".to_string(), apply::DeployHost::default())]
            .into_iter()
            .collect();

        let membership =
            membership_diff_for_apply(&firewall, &current, Some(&network), &[machine], "n")
                .unwrap();

        assert_eq!(membership.joins, vec![host]);
    }

    #[test]
    fn online_managed_machine_outside_spec_is_removed() {
        let machine = ipc::ManagedMachineInfo {
            identity: iroh::SecretKey::generate().public(),
            hostname: "web".parse().unwrap(),
            enrolled_at: ipc::UnixTimestampSecs::from_secs(100),
            last_seen: None,
            state: ipc::ManagedMachineState::Online,
            networks: vec![ipc::NetworkName::new("n".to_string())],
        };
        let host: ipc::MachineHostname = "web".parse().unwrap();
        let current = HashSet::new();
        let firewall = apply::DeployNetwork::new();

        let membership =
            membership_diff_for_apply(&firewall, &current, None, &[machine], "n").unwrap();

        assert_eq!(membership.leaves, vec![host]);
    }
}
