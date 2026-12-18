//! Inline interactive picker for reviewing suggested firewall rules.
//!
//! Drawn with `crossterm` in raw mode but **without** the alternate screen, so
//! the list renders in place and (once resolved) the daemon's result line stays
//! in scrollback. Only used when stdout is a TTY; non-TTY / `--json` callers use
//! the static fallback in `cli::firewall`.

use std::io::{Write, stderr};

use anyhow::Result;
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    queue,
    style::Print,
    terminal,
};
use ray_proto::{firewall::Protocol, ipc::FirewallRuleView};
use unicode_width::UnicodeWidthStr;

use super::{
    firewall::{PeerDisplay, action_cell, describe_rule_cells, summarize_rules},
    layout, style,
};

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

/// Run the picker over `rules`. `peers[i]` is the display classification for
/// `rules[i].peer`, for presentation only: the resolution carries the rules
/// unchanged.
/// Returns `None` if the user aborted (Ctrl-C): no changes should be sent.
/// Returns an empty resolution if the user quit without deciding anything.
pub fn run(
    network: &str,
    rules: &[FirewallRuleView],
    peers: &[PeerDisplay],
) -> Result<Option<Resolution>> {
    let mut decisions = vec![Decision::Undecided; rules.len()];
    let mut idx = 0usize;
    let mut out = stderr();

    terminal::enable_raw_mode()?;
    let mut prev_rows = 0usize;
    let outcome = (|| -> Result<Option<()>> {
        loop {
            let rendered = render(network, rules, peers, &decisions, idx);
            if prev_rows > 0 {
                queue!(
                    out,
                    cursor::MoveToColumn(0),
                    cursor::MoveUp(prev_rows as u16)
                )?;
            }
            queue!(
                out,
                terminal::Clear(terminal::ClearType::FromCursorDown),
                Print(&rendered.styled)
            )?;
            out.flush()?;
            let cols = terminal::size().map(|(w, _)| usize::from(w)).unwrap_or(0);
            prev_rows = visual_rows(&rendered.plain_lines, cols);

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
    if prev_rows > 0 {
        let _ = queue!(
            out,
            cursor::MoveToColumn(0),
            cursor::MoveUp(prev_rows as u16)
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

struct RenderedFrame {
    styled: String,
    plain_lines: Vec<String>,
}

fn render(
    network: &str,
    rules: &[FirewallRuleView],
    peers: &[PeerDisplay],
    decisions: &[Decision],
    cursor: usize,
) -> RenderedFrame {
    let n_accept = decisions.iter().filter(|d| **d == Decision::Accept).count();
    let n_deny = decisions.iter().filter(|d| **d == Decision::Deny).count();

    let include_port = rules.iter().any(|r| r.protocol != Protocol::Icmp);
    let mut rows: Vec<Vec<layout::Cell>> = Vec::with_capacity(rules.len());
    let mut plain_rows: Vec<Vec<layout::Cell>> = Vec::with_capacity(rules.len());
    for (i, r) in rules.iter().enumerate() {
        let pointer = if i == cursor { "›" } else { " " };
        let (mark_plain, mark_styled) = match decisions[i] {
            Decision::Accept => ("✓", style::check()),
            Decision::Deny => ("✗", style::cross()),
            Decision::Undecided => ("·", style::faint("·")),
        };
        let peer = peers
            .get(i)
            .cloned()
            .unwrap_or_else(|| PeerDisplay::from_resolved(&r.peer, None));
        let body_cells = describe_rule_cells(r, &peer, include_port);
        let action_word = r.action.to_string();

        let mut plain_row = Vec::with_capacity(3 + body_cells.len());
        plain_row.push(layout::Cell::plain(pointer));
        plain_row.push(layout::Cell::plain(mark_plain));
        plain_row.push(layout::Cell::plain(action_word));
        for cell in &body_cells {
            plain_row.push(layout::Cell::plain(cell.plain_text().to_string()));
        }
        plain_rows.push(plain_row);

        let mut row = Vec::with_capacity(3 + body_cells.len());
        row.push(layout::Cell::new(pointer, style::rose(pointer)));
        row.push(layout::Cell::new(mark_plain, mark_styled));
        row.push(action_cell(r.action));
        row.extend(body_cells);
        rows.push(row);
    }

    let safe_net = style::printable(network);
    let count = match rules.len() {
        1 => "1 firewall rule".to_string(),
        n => format!("{n} firewall rules"),
    };
    let header_plain = format!("  {safe_net} suggests {count}");
    let header_styled = format!(
        "  {} {}",
        style::bold(&safe_net),
        style::faint(&format!("suggests {count}")),
    );

    let summary = summarize_rules(rules, peers);
    let show_summary = summary.len() < rules.len();

    let table_styled = layout::columns(&rows, 2);
    let table_plain = layout::columns(&plain_rows, 2);

    let footer_counts_plain = format!("  {n_accept} accepted · {n_deny} denied");
    let footer_counts_styled = format!(
        "  {} accepted · {} denied",
        style::green(&n_accept.to_string()),
        style::red(&n_deny.to_string()),
    );
    let help = "↑↓ move · enter accept · d deny · a accept all · q done";
    let footer_help_plain = format!("  {help}");
    let footer_help_styled = format!("  {}", style::faint(help));

    let mut styled_lines = vec![header_styled];
    let mut plain_lines = vec![header_plain];
    if show_summary {
        for item in &summary {
            styled_lines.push(format!("    {}", item.styled));
            plain_lines.push(format!("    {}", item.plain));
        }
    }
    styled_lines.push(String::new());
    plain_lines.push(String::new());
    for line in table_styled.lines() {
        styled_lines.push(format!("  {line}"));
    }
    for line in table_plain.lines() {
        plain_lines.push(format!("  {line}"));
    }
    styled_lines.push(String::new());
    plain_lines.push(String::new());
    styled_lines.push(footer_counts_styled);
    plain_lines.push(footer_counts_plain);
    styled_lines.push(footer_help_styled);
    plain_lines.push(footer_help_plain);

    // Trailing CRLF so cursor-row math matches the number of rendered lines.
    let styled = format!("{}\r\n", styled_lines.join("\r\n"));
    RenderedFrame {
        styled,
        plain_lines,
    }
}

/// Number of visual terminal rows occupied by `plain_lines` at width `cols`.
fn visual_rows(plain_lines: &[String], cols: usize) -> usize {
    if cols == 0 {
        return plain_lines.len();
    }
    plain_lines
        .iter()
        .map(|line| {
            let width = UnicodeWidthStr::width(line.as_str());
            if width == 0 {
                1
            } else {
                (width - 1) / cols + 1
            }
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use ray_proto::firewall::{Action, Direction, Protocol};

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
    fn rows_describe_rules_in_plain_english() {
        let rules = [
            rule("1122334455", Protocol::Any, "*"),
            rule("6677889900", Protocol::Tcp, "22"),
            rule("any", Protocol::Udp, "*"),
            rule("any except build-box", Protocol::Icmp, "*"),
        ];
        let peers = [
            PeerDisplay::from_resolved("1122334455", Some("build-box")),
            PeerDisplay::from_resolved("6677889900", Some("6677889900")),
            PeerDisplay::from_resolved("any", Some("any")),
            PeerDisplay::from_resolved("any except build-box", Some("any except build-box")),
        ];
        let frame = render("work", &rules, &peers, &[Decision::Undecided; 4], 0);
        let lines = &frame.plain_lines;
        assert!(lines[0].contains("suggests 4 firewall rules"));
        assert!(lines[2].contains("any protocol  on any port  from build-box (1122334455)"));
        assert!(lines[2].ends_with("in work"));
        assert!(lines[3].contains("tcp traffic   on port 22   from unknown peer (6677889900)"));
        assert!(lines[4].contains("udp traffic   on any port  from all peers"));
        assert!(lines[5].contains("icmp traffic               from all peers except build-box"));
        // Every row's `from` and `in work` display columns line up.
        let display_col = |line: &str, needle: &str| {
            line.find(needle)
                .map(|byte| UnicodeWidthStr::width(&line[..byte]))
        };
        let from_cols: Vec<_> = lines[2..=5]
            .iter()
            .map(|l| display_col(l, "from "))
            .collect();
        assert!(from_cols.iter().all(|c| *c == from_cols[0] && c.is_some()));
        let net_cols: Vec<_> = lines[2..=5]
            .iter()
            .map(|l| display_col(l, "in work"))
            .collect();
        assert!(net_cols.iter().all(|c| *c == net_cols[0] && c.is_some()));
    }

    #[test]
    fn shows_collapsed_summary_when_rules_group_together() {
        let rules = [
            rule("1122334455", Protocol::Tcp, "8080"),
            rule("1122334455", Protocol::Tcp, "1234"),
            rule("6677889900", Protocol::Tcp, "8080"),
            rule("6677889900", Protocol::Tcp, "1234"),
        ];
        let peers = [
            PeerDisplay::from_resolved("1122334455", Some("userA")),
            PeerDisplay::from_resolved("1122334455", Some("userA")),
            PeerDisplay::from_resolved("6677889900", Some("userB")),
            PeerDisplay::from_resolved("6677889900", Some("userB")),
        ];
        let frame = render("work", &rules, &peers, &[Decision::Undecided; 4], 0);
        assert!(frame.plain_lines[0].contains("suggests 4 firewall rules"));
        assert_eq!(
            frame.plain_lines[1].trim(),
            "allow tcp traffic on ports 8080, 1234 from userA and userB in work"
        );
    }

    #[test]
    fn visual_rows_accounts_for_line_wrapping() {
        let lines = vec![
            "a".repeat(10),
            "b".repeat(20),
            "c".repeat(21),
            String::new(),
        ];
        assert_eq!(visual_rows(&lines, 20), 1 + 1 + 2 + 1);
    }
}
