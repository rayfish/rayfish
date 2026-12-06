//! Inline interactive picker for reviewing suggested firewall rules.
//!
//! Drawn with `crossterm` in raw mode but **without** the alternate screen, so
//! the table renders in place and (once resolved) the daemon's result line stays
//! in scrollback. Only used when stdout is a TTY; non-TTY / `--json` callers use
//! the static fallback in `main`.

use std::io::{Write, stderr};

use anyhow::Result;
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    queue,
    style::Print,
    terminal,
};
use ray_proto::{
    firewall::{Direction, Protocol},
    ipc::FirewallRuleView,
};

use super::{layout, style};

#[derive(Clone, Copy, PartialEq)]
enum Decision {
    Undecided,
    Accept,
    Deny,
}

/// The user's per-rule decisions, split into accept/deny view lists.
pub struct Resolution {
    pub accept: Vec<FirewallRuleView>,
    pub deny: Vec<FirewallRuleView>,
}

impl Resolution {
    /// Whether the user decided nothing (quit with every rule undecided).
    pub fn is_empty(&self) -> bool {
        self.accept.is_empty() && self.deny.is_empty()
    }
}

/// Run the picker over `rules`. `names[i]` is the machine `rules[i].peer`
/// resolves to, for display only: the resolution carries the rules unchanged.
/// Returns `None` if the user aborted (Ctrl-C): no changes should be sent.
/// Returns an empty resolution if the user quit without deciding anything.
pub fn run(
    network: &str,
    rules: &[FirewallRuleView],
    names: &[String],
) -> Result<Option<Resolution>> {
    let mut decisions = vec![Decision::Undecided; rules.len()];
    let mut idx = 0usize;
    let mut out = stderr();

    terminal::enable_raw_mode()?;
    let mut prev_lines = 0usize;
    let outcome = (|| -> Result<Option<()>> {
        loop {
            let frame = render(network, rules, names, &decisions, idx);
            if prev_lines > 0 {
                queue!(
                    out,
                    cursor::MoveToColumn(0),
                    cursor::MoveUp(prev_lines as u16)
                )?;
            }
            queue!(
                out,
                terminal::Clear(terminal::ClearType::FromCursorDown),
                Print(&frame)
            )?;
            out.flush()?;
            prev_lines = frame.matches('\n').count();

            if let Event::Key(k) = event::read()?
                && k.kind == KeyEventKind::Press
            {
                let last = rules.len().saturating_sub(1);
                match (k.code, k.modifiers) {
                    (KeyCode::Char('c'), KeyModifiers::CONTROL) => return Ok(None),
                    (KeyCode::Up, _) | (KeyCode::Char('k'), _) => idx = idx.saturating_sub(1),
                    (KeyCode::Down, _) | (KeyCode::Char('j'), _) => idx = (idx + 1).min(last),
                    (KeyCode::Enter, _) => {
                        decisions[idx] = Decision::Accept;
                        idx = (idx + 1).min(last);
                    }
                    (KeyCode::Char('d'), _) => {
                        decisions[idx] = Decision::Deny;
                        idx = (idx + 1).min(last);
                    }
                    (KeyCode::Char('a'), _) => {
                        decisions.iter_mut().for_each(|d| *d = Decision::Accept)
                    }
                    (KeyCode::Char('q'), _) | (KeyCode::Esc, _) => break,
                    _ => {}
                }
            }
        }
        Ok(Some(()))
    })();

    // Erase the interactive frame so the caller's result line prints on a clean
    // slate, then restore the terminal regardless of how we exited.
    if prev_lines > 0 {
        let _ = queue!(
            out,
            cursor::MoveToColumn(0),
            cursor::MoveUp(prev_lines as u16)
        );
    }
    let _ = queue!(out, terminal::Clear(terminal::ClearType::FromCursorDown));
    let _ = out.flush();
    terminal::disable_raw_mode()?;

    match outcome? {
        None => Ok(None),
        Some(()) => {
            let mut res = Resolution {
                accept: Vec::new(),
                deny: Vec::new(),
            };
            for (rule, d) in rules.iter().zip(&decisions) {
                match d {
                    Decision::Accept => res.accept.push(rule.clone()),
                    Decision::Deny => res.deny.push(rule.clone()),
                    Decision::Undecided => {}
                }
            }
            Ok(Some(res))
        }
    }
}

fn render(
    network: &str,
    rules: &[FirewallRuleView],
    names: &[String],
    decisions: &[Decision],
    cursor: usize,
) -> String {
    let n_accept = decisions.iter().filter(|d| **d == Decision::Accept).count();
    let n_deny = decisions.iter().filter(|d| **d == Decision::Deny).count();

    let mut rows: Vec<Vec<layout::Cell>> = Vec::with_capacity(rules.len());
    for (i, r) in rules.iter().enumerate() {
        let pointer = if i == cursor { "›" } else { " " };
        let (mark_plain, mark_styled) = match decisions[i] {
            Decision::Accept => ("✓", style::check()),
            Decision::Deny => ("✗", style::cross()),
            Decision::Undecided => ("·", style::faint("·")),
        };
        let action = r.action.to_string();
        let way = match r.direction {
            Direction::In => "from",
            Direction::Out => "to",
        };
        let id = style::printable(&r.peer).to_string();
        let name = names
            .get(i)
            .map(|n| style::printable(n).to_string())
            .unwrap_or_else(|| id.clone());
        let (machine, id_note) = if r.peer == "any" || r.peer == "*" {
            ("any machine".to_string(), String::new())
        } else if name == id {
            ("unknown machine".to_string(), id)
        } else {
            (name, id)
        };
        let traffic = traffic(r);
        rows.push(vec![
            layout::Cell::new(pointer, style::rose(pointer)),
            layout::Cell::new(mark_plain, mark_styled),
            layout::Cell::new(action.clone(), action_styled(&action)),
            layout::Cell::new(way, style::faint(way)),
            layout::Cell::new(machine.clone(), style::bold(&machine)),
            layout::Cell::new(id_note.clone(), style::faint(&id_note)),
            layout::Cell::new(traffic.clone(), style::value(&traffic)),
        ]);
    }

    let count = match rules.len() {
        1 => "1 firewall rule".to_string(),
        n => format!("{n} firewall rules"),
    };
    let header = format!(
        "  {} {}",
        style::bold(network),
        style::faint(&format!("suggests {count}")),
    );
    let table = layout::columns(&rows, 2);
    let table = table
        .lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\r\n");
    let footer = format!(
        "  {} accepted · {} denied\r\n  {}",
        style::green(&n_accept.to_string()),
        style::red(&n_deny.to_string()),
        style::faint("↑↓ move · enter accept · d deny · a accept all · q done"),
    );
    // Trailing newline so cursor-line math (counting '\n') is stable.
    format!("{header}\r\n\r\n{table}\r\n\r\n{footer}\r\n")
}

/// What a rule matches, in words: `all traffic`, `tcp 22`, `udp any port`.
fn traffic(r: &FirewallRuleView) -> String {
    match (r.protocol, r.port.as_str()) {
        (Protocol::Any, "*") => "all traffic".to_string(),
        (Protocol::Any, port) => format!("port {port}"),
        (Protocol::Icmp, _) => "icmp".to_string(),
        (proto, "*") => format!("{proto} any port"),
        (proto, port) => format!("{proto} {port}"),
    }
}

fn action_styled(action: &str) -> String {
    if action == "deny" {
        style::red(action)
    } else {
        style::green(action)
    }
}

#[cfg(test)]
mod tests {
    use ray_proto::firewall::Action;

    use super::*;

    fn rule(peer: &str, protocol: Protocol, port: &str) -> FirewallRuleView {
        FirewallRuleView {
            direction: Direction::In,
            action: Action::Allow,
            protocol,
            port: port.to_string(),
            peer: peer.to_string(),
            network: "work".to_string(),
            suggested_by: Some("work".to_string()),
        }
    }

    #[test]
    fn rows_name_the_machine_and_the_traffic() {
        let rules = [
            rule("6b188505b0", Protocol::Any, "*"),
            rule("a5c332c6a6", Protocol::Tcp, "22"),
            rule("any", Protocol::Udp, "*"),
        ];
        let names = [
            "build-box".to_string(),
            "a5c332c6a6".to_string(),
            "any".to_string(),
        ];
        let frame = render("work", &rules, &names, &[Decision::Undecided; 3], 0);
        let lines: Vec<&str> = frame.split("\r\n").collect();
        assert!(lines[0].contains("suggests 3 firewall rules"));
        assert!(lines[2].contains("build-box") && lines[2].contains("all traffic"));
        assert!(lines[2].contains("6b188505b0"));
        assert!(lines[3].contains("unknown machine") && lines[3].contains("tcp 22"));
        assert!(lines[4].contains("any machine") && lines[4].contains("udp any port"));
    }
}
