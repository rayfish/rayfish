//! A port counts as blocked only when the host firewall itself says so; a tool
//! that cannot be read is reported, never guessed.

/// What the host firewall would do to an inbound mesh connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No host firewall, or one that lets the port through.
    Clear,
    /// A default-deny inbound policy with nothing permitting this port.
    WouldBlock {
        /// The firewall front-end we recognised, for the message.
        manager: Manager,
        /// Copy-pasteable command that opens the port on the mesh interface.
        fix: String,
    },
    /// Could not read the ruleset (missing tool, no permission, unknown format).
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub enum Manager {
    Ufw,
    Firewalld,
    Iptables,
    Nftables,
}

impl Manager {
    /// The command that opens `port` for inbound TCP on `tun` only. Mesh SSH
    /// binds the overlay's IPv6 address, so `ip6tables` is the only raw ruleset
    /// that can drop the connection. ufw and firewalld apply to both families
    /// from one command and so name neither.
    /// Only the Linux detector builds a fix; elsewhere nothing constructs a
    /// `WouldBlock`, and this module's tests are Linux-only too (they parse
    /// `iptables`/`ufw` output), so off Linux nothing calls this at all.
    #[cfg(target_os = "linux")]
    fn fix_command(self, tun: &str, port: u16) -> String {
        match self {
            Manager::Ufw => format!("ufw allow in on {tun} to any port {port} proto tcp"),
            Manager::Firewalld => format!(
                "firewall-cmd --permanent --zone=trusted --add-interface={tun} && firewall-cmd --reload"
            ),
            Manager::Iptables => {
                format!("ip6tables -I INPUT -i {tun} -p tcp --dport {port} -j ACCEPT")
            }
            Manager::Nftables => {
                format!("nft add rule inet filter input iifname \"{tun}\" tcp dport {port} accept")
            }
        }
    }
}

impl Verdict {
    /// The warning to show an operator, or `None` when there is nothing wrong.
    pub fn warning(&self, port: u16) -> Option<String> {
        match self {
            Verdict::WouldBlock { manager, fix } => Some(format!(
                "{} is blocking inbound TCP port {port} on the mesh interface, which is where \
                 mesh SSH actually listens (mesh `:22` is mapped to {port} internally, so an \
                 \"allow 22\" rule does not cover it). Connections will hang until you run:\n  {fix}",
                <&str>::from(manager),
            )),
            _ => None,
        }
    }
}

/// Whether the host firewall would drop inbound TCP to `port` arriving on `tun`.
/// Runs the firewall CLIs read-only.
///
/// The IPv4 and IPv6 rulesets are independent, and reading the wrong one is
/// worse than reading none: an IPv6-only data plane behind a permissive
/// `iptables` and a default-DROP `ip6tables` is exactly the silent hang this
/// module exists to catch, and it would report [`Verdict::Clear`].
#[cfg(target_os = "linux")]
fn check_inbound_tcp_with(
    tun: &str,
    port: u16,
    run: &mut impl FnMut(&[&str]) -> Option<String>,
) -> Verdict {
    // ufw and firewalld both render into iptables/nft, so the ruleset below is
    // the ground truth either way. Identify the front-end first purely so the
    // fix we print is the one the operator's own tooling will accept: telling a
    // ufw user to run `iptables -I` invites a rule their next `ufw reload`
    // silently discards.
    let manager = detect_manager(run);

    // Both ladders, and a block from either one wins. They are not alternatives:
    // on an iptables-nft host `ip6tables -S` shows only its own (often empty,
    // ACCEPT) table, while a native `inet filter` with `policy drop` sits beside
    // it and drops the connection all the same. Stopping at the first answer
    // reported that host clear, including right after `ensure_inbound_tcp` added
    // an ip6tables rule that could not help.
    let ip6 = run(&["ip6tables", "-S"]).and_then(|rules| iptables_blocks_port(&rules, tun, port));
    // `nft list ruleset` prints every family at once; the `inet` tables both
    // distros and we generate cover v4 and v6 together. Tables the ip6tables
    // pass already read are left out so the same rules are not judged twice.
    let nft = run(&["nft", "list", "ruleset"])
        .and_then(|ruleset| nft_blocks_port(&native_v6_tables(&ruleset, ip6.is_some()), tun, port));
    match (ip6, nft) {
        (Some(true), _) => would_block(manager.unwrap_or(Manager::Iptables), tun, port),
        (_, Some(true)) => would_block(manager.unwrap_or(Manager::Nftables), tun, port),
        (Some(false), _) | (_, Some(false)) => Verdict::Clear,
        (None, None) => Verdict::Unknown,
    }
}

/// The tables of an `nft list ruleset` dump that can drop an IPv6 connection
/// and are not someone else's view of iptables: `ip` (IPv4-only) tables are
/// dropped, and so, when `skip_iptables_nft`, are tables iptables-nft owns (it
/// names its base chains `INPUT`/`FORWARD`/`OUTPUT`; native rulesets do not).
#[cfg(target_os = "linux")]
fn native_v6_tables(ruleset: &str, skip_iptables_nft: bool) -> String {
    let mut out = String::new();
    let mut block = String::new();
    for line in ruleset.lines() {
        block.push_str(line);
        block.push('\n');
        // A table closes on a `}` in column 0; everything nested is indented.
        if line.starts_with('}') {
            let header = block.lines().next().unwrap_or_default();
            let v4_only = header.starts_with("table ip ");
            let iptables_nft = ["chain INPUT {", "chain FORWARD {", "chain OUTPUT {"]
                .iter()
                .any(|c| block.contains(c));
            if !v4_only && !(skip_iptables_nft && iptables_nft) {
                out.push_str(&block);
            }
            block.clear();
        }
    }
    out
}

/// Allow mesh SSH through active UFW or unmanaged ip6tables, then verify it.
/// Other managers are read-only. Existing rules are never removed or replaced.
///
/// Linux-only in substance: macOS ships pf disabled by default and BSD hosts do
/// not run the mesh SSH NAT, so elsewhere this reports [`Verdict::Unknown`]
/// rather than guessing.
pub fn ensure_inbound_tcp(tun: &str, port: u16) -> Verdict {
    #[cfg(target_os = "linux")]
    {
        ensure_inbound_tcp_with(tun, port, &mut run)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (tun, port);
        Verdict::Unknown
    }
}

#[cfg(target_os = "linux")]
fn ensure_inbound_tcp_with(
    tun: &str,
    port: u16,
    run: &mut impl FnMut(&[&str]) -> Option<String>,
) -> Verdict {
    let before = check_inbound_tcp_with(tun, port, run);
    let Verdict::WouldBlock { manager, .. } = &before else {
        return before;
    };
    let port_arg = port.to_string();
    let installed = match manager {
        Manager::Ufw => run(&[
            "ufw", "allow", "in", "on", tun, "to", "any", "port", &port_arg, "proto", "tcp",
        ])
        .is_some(),
        Manager::Iptables => {
            let mut args = [
                "ip6tables",
                "-w",
                "5",
                "-C",
                "INPUT",
                "-i",
                tun,
                "-p",
                "tcp",
                "--dport",
                &port_arg,
                "-j",
                "ACCEPT",
            ];
            if run(&args).is_some() {
                true
            } else {
                args[3] = "-I";
                run(&args).is_some()
            }
        }
        _ => return before,
    };
    if !installed {
        tracing::warn!(
            manager = <&str>::from(manager),
            "could not add the mesh SSH firewall rule"
        );
        return before;
    }
    match check_inbound_tcp_with(tun, port, run) {
        Verdict::Clear => {
            tracing::info!(
                manager = <&str>::from(manager),
                interface = tun,
                port,
                "allowed mesh SSH through the host firewall"
            );
            Verdict::Clear
        }
        // Keep the actionable warning if the write could not be verified.
        Verdict::Unknown => before,
        blocked => blocked,
    }
}

#[cfg(target_os = "linux")]
fn would_block(manager: Manager, tun: &str, port: u16) -> Verdict {
    Verdict::WouldBlock {
        manager,
        fix: manager.fix_command(tun, port),
    }
}

/// Which front-end owns the ruleset, if we can tell.
#[cfg(target_os = "linux")]
pub(crate) fn detect_manager(run: &mut impl FnMut(&[&str]) -> Option<String>) -> Option<Manager> {
    if run(&["ufw", "status"]).is_some_and(|s| s.contains("Status: active")) {
        return Some(Manager::Ufw);
    }
    if run(&["firewall-cmd", "--state"]).is_some_and(|s| s.trim() == "running") {
        return Some(Manager::Firewalld);
    }
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn run(argv: &[&str]) -> Option<String> {
    crate::child::stdout_of(argv[0], &argv[1..])
}

/// `Some(true)` if this iptables ruleset drops inbound TCP to `port` on `tun`,
/// `Some(false)` if it lets it through, `None` if the dump says nothing about an
/// INPUT policy (so the caller should try another backend).
#[cfg(target_os = "linux")]
fn iptables_blocks_port(rules: &str, tun: &str, port: u16) -> Option<bool> {
    let policy = rules
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("-P INPUT "))?;
    // An ACCEPT policy cannot be the thing swallowing the packet: even with no
    // matching rule the packet is delivered.
    if !policy.ends_with(" DROP") && !policy.ends_with(" REJECT") {
        return Some(false);
    }
    Some(!rules.lines().any(|l| iptables_line_permits(l, tun, port)))
}

/// Whether one `iptables -S` line could let our port in. Interface-wide accepts
/// count: an operator who trusted the whole TUN has already made the decision.
#[cfg(target_os = "linux")]
fn iptables_line_permits(line: &str, tun: &str, port: u16) -> bool {
    if !line.contains("-j ACCEPT") {
        return false;
    }
    let fields: Vec<&str> = line.split_whitespace().collect();
    let has_flag = |flag: &str, want: &str| {
        fields
            .windows(2)
            .any(|w| w[0] == flag && w[1].trim_end_matches('/') == want)
    };
    // `-i tun0 -j ACCEPT` with no port restriction: everything on the TUN is in.
    if has_flag("-i", tun) && !fields.contains(&"--dport") {
        return true;
    }
    has_flag("--dport", &port.to_string())
}

/// The nftables equivalent. `None` when no input chain declares a policy.
#[cfg(target_os = "linux")]
fn nft_blocks_port(ruleset: &str, tun: &str, port: u16) -> Option<bool> {
    let mut saw_input_policy = false;
    let mut deny_policy = false;
    for line in ruleset.lines().map(str::trim) {
        if line.contains("hook input") {
            saw_input_policy = true;
            if line.contains("policy drop") || line.contains("policy reject") {
                deny_policy = true;
            }
        }
    }
    if !saw_input_policy {
        return None;
    }
    if !deny_policy {
        return Some(false);
    }
    Some(!ruleset.lines().any(|l| nft_line_permits(l, tun, port)))
}

#[cfg(target_os = "linux")]
fn nft_line_permits(line: &str, tun: &str, port: u16) -> bool {
    if !line.contains("accept") || line.contains("hook input") {
        return false;
    }
    if line.contains(&format!("dport {port}")) {
        return true;
    }
    // A blanket `iifname "tun0" ... accept` with no port match.
    line.contains(&format!("iifname \"{tun}\"")) && !line.contains("dport")
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    mod netfilter {
        use super::super::*;

        const BLOCKED_TEST_RULES: &str = "-P INPUT DROP\n";
        const ALLOWED_TEST_RULES: &str =
            "-P INPUT DROP\n-A INPUT -i mesh-test -p tcp --dport 4242 -j ACCEPT\n";

        struct TestFirewall {
            ufw_status: Option<&'static str>,
            firewalld_active: bool,
            raw_rule_exists: bool,
            rules: Option<&'static str>,
            nft: Option<&'static str>,
            after_write: Option<&'static str>,
            fail_write: bool,
            writes: usize,
        }

        impl TestFirewall {
            fn blocked() -> Self {
                Self {
                    ufw_status: Some("Status: active"),
                    firewalld_active: false,
                    raw_rule_exists: false,
                    rules: Some(BLOCKED_TEST_RULES),
                    nft: None,
                    after_write: Some(ALLOWED_TEST_RULES),
                    fail_write: false,
                    writes: 0,
                }
            }

            fn run(&mut self, args: &[&str]) -> Option<String> {
                match args {
                    ["ufw", "status"] => self.ufw_status.map(str::to_owned),
                    ["firewall-cmd", "--state"] => self.firewalld_active.then(|| "running".into()),
                    ["nft", "list", "ruleset"] => self.nft.map(str::to_owned),
                    ["ip6tables", "-S"] => self.rules.map(str::to_owned),
                    ["ip6tables", "-w", "5", "-C", ..] => {
                        assert_eq!(args, Self::raw_args("-C"));
                        if self.raw_rule_exists {
                            self.rules = self.after_write;
                            Some(String::new())
                        } else {
                            None
                        }
                    }
                    _ => {
                        if self.ufw_status == Some("Status: active") {
                            assert_eq!(
                                args,
                                [
                                    "ufw",
                                    "allow",
                                    "in",
                                    "on",
                                    "mesh-test",
                                    "to",
                                    "any",
                                    "port",
                                    "4242",
                                    "proto",
                                    "tcp"
                                ]
                            );
                        } else {
                            assert_eq!(args, Self::raw_args("-I"));
                        }
                        self.writes += 1;
                        if self.fail_write {
                            return None;
                        }
                        self.rules = self.after_write;
                        Some("Rule added".into())
                    }
                }
            }

            fn ensure(&mut self) -> Verdict {
                ensure_inbound_tcp_with("mesh-test", 4242, &mut |args| self.run(args))
            }

            fn raw_args(action: &str) -> [&str; 13] {
                [
                    "ip6tables",
                    "-w",
                    "5",
                    action,
                    "INPUT",
                    "-i",
                    "mesh-test",
                    "-p",
                    "tcp",
                    "--dport",
                    "4242",
                    "-j",
                    "ACCEPT",
                ]
            }
        }

        #[test]
        fn blocked_ufw_gets_one_interface_scoped_rule() {
            let mut firewall = TestFirewall::blocked();
            assert_eq!(firewall.ensure(), Verdict::Clear);
            assert_eq!(firewall.writes, 1);
            assert_eq!(firewall.ensure(), Verdict::Clear);
            assert_eq!(
                firewall.writes, 1,
                "repeated enable must not add another rule"
            );
        }

        #[test]
        fn ufw_failures_keep_the_manual_fix_warning() {
            let mut failed = TestFirewall::blocked();
            failed.fail_write = true;
            let mut still_blocked = TestFirewall::blocked();
            still_blocked.after_write = Some(BLOCKED_TEST_RULES);
            let mut unreadable = TestFirewall::blocked();
            unreadable.after_write = None;
            for mut firewall in [failed, still_blocked, unreadable] {
                assert_eq!(
                    firewall.ensure(),
                    would_block(Manager::Ufw, "mesh-test", 4242)
                );
                assert_eq!(firewall.writes, 1);
            }
        }

        #[test]
        fn clear_unknown_and_other_managed_firewalls_are_not_modified() {
            let mut clear = TestFirewall::blocked();
            clear.rules = Some(ALLOWED_TEST_RULES);
            let mut unknown = TestFirewall::blocked();
            unknown.rules = None;
            let mut firewalld = TestFirewall::blocked();
            firewalld.ufw_status = None;
            firewalld.firewalld_active = true;
            for mut firewall in [clear, unknown, firewalld] {
                firewall.ensure();
                assert_eq!(firewall.writes, 0);
            }
        }

        #[test]
        fn missing_or_inactive_ufw_falls_back_to_ip6tables() {
            for ufw_status in [None, Some("Status: inactive")] {
                let mut firewall = TestFirewall::blocked();
                firewall.ufw_status = ufw_status;
                assert_eq!(firewall.ensure(), Verdict::Clear);
                assert_eq!(firewall.writes, 1);
                assert_eq!(firewall.ensure(), Verdict::Clear);
                assert_eq!(firewall.writes, 1);
            }
        }

        #[test]
        fn ip6tables_does_not_duplicate_an_existing_rule() {
            let mut firewall = TestFirewall::blocked();
            firewall.ufw_status = None;
            firewall.raw_rule_exists = true;
            assert_eq!(firewall.ensure(), Verdict::Clear);
            assert_eq!(firewall.writes, 0);
        }

        #[test]
        fn ip6tables_failure_keeps_the_manual_fix_warning() {
            let mut firewall = TestFirewall::blocked();
            firewall.ufw_status = None;
            firewall.fail_write = true;
            assert_eq!(
                firewall.ensure(),
                would_block(Manager::Iptables, "mesh-test", 4242)
            );
            assert_eq!(firewall.writes, 1);
        }

        /// iptables-nft beside a native ruleset: `ip6tables -S` shows its own empty
        /// ACCEPT table, and the native `inet filter` drops the connection anyway.
        const NATIVE_INET_DROP: &str = "\
        table ip6 filter {
\tchain INPUT {
\t\ttype filter hook input priority filter; policy accept;
\t}
}
table inet filter {
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\ttcp dport 22 accept
\t}
}
";

        #[test]
        fn a_native_nft_drop_is_seen_past_an_accepting_ip6tables() {
            let mut firewall = TestFirewall::blocked();
            firewall.ufw_status = None;
            firewall.rules = Some("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
            firewall.nft = Some(NATIVE_INET_DROP);
            assert_eq!(
                check_inbound_tcp_with("mesh-test", 4242, &mut |a| firewall.run(a)),
                would_block(Manager::Nftables, "mesh-test", 4242)
            );
            // Nothing is written to a ruleset we do not manage, and the warning stays.
            assert_eq!(
                firewall.ensure(),
                would_block(Manager::Nftables, "mesh-test", 4242)
            );
            assert_eq!(firewall.writes, 0);
        }

        #[test]
        fn an_ip6tables_rule_does_not_hide_a_native_drop_after_ensure() {
            let mut firewall = TestFirewall::blocked();
            firewall.ufw_status = None;
            firewall.nft = Some(NATIVE_INET_DROP);
            assert_eq!(
                firewall.ensure(),
                would_block(Manager::Nftables, "mesh-test", 4242),
                "the ip6tables rule went in but the native table still drops"
            );
            assert_eq!(firewall.writes, 1);
        }

        #[test]
        fn iptables_nft_and_v4_tables_are_not_judged_twice() {
            // ip6tables already said this port is allowed; its nft rendering (whose
            // rule text the nft parser does not recognise) and an IPv4 table must not
            // overrule that.
            let mut firewall = TestFirewall::blocked();
            firewall.ufw_status = None;
            firewall.rules = Some(ALLOWED_TEST_RULES);
            firewall.nft = Some(
                "table ip6 filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n\
                 table ip filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n",
            );
            assert_eq!(
                check_inbound_tcp_with("mesh-test", 4242, &mut |a| firewall.run(a)),
                Verdict::Clear
            );
        }

        // The ruleset from the host that prompted this module: ufw active, default
        // deny inbound, "22/tcp ALLOW" and nothing else. Mesh SSH listens on 30022.
        const UFW_DENY_ALLOWING_22: &str = "\
        -P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N ufw-user-input
-A INPUT -j ufw-before-input
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
";

        #[test]
        fn allowing_22_does_not_cover_the_nat_port() {
            // The exact failure: `ufw allow 22/tcp` is present, the operator
            // believes SSH is open, and the mesh SSH port is still dropped.
            assert_eq!(
                iptables_blocks_port(UFW_DENY_ALLOWING_22, "tun0", 30022),
                Some(true)
            );
            assert_eq!(
                iptables_blocks_port(UFW_DENY_ALLOWING_22, "tun0", 22),
                Some(false)
            );
        }

        #[test]
        fn explicit_rule_for_the_nat_port_clears_it() {
            let rules = format!(
                "{UFW_DENY_ALLOWING_22}-A ufw-user-input -p tcp -m tcp --dport 30022 -j ACCEPT\n"
            );
            assert_eq!(iptables_blocks_port(&rules, "tun0", 30022), Some(false));
        }

        #[test]
        fn trusting_the_whole_tun_clears_it() {
            // `-i tun0 -j ACCEPT` is a decision the operator already made; warning
            // them anyway would be noise.
            let rules = format!("{UFW_DENY_ALLOWING_22}-A ufw-user-input -i tun0 -j ACCEPT\n");
            assert_eq!(iptables_blocks_port(&rules, "tun0", 30022), Some(false));
            // ...but trusting a *different* interface does not.
            let other = format!("{UFW_DENY_ALLOWING_22}-A ufw-user-input -i eth0 -j ACCEPT\n");
            assert_eq!(iptables_blocks_port(&other, "tun0", 30022), Some(true));
        }

        #[test]
        fn accept_policy_is_never_a_block() {
            let rules = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n";
            assert_eq!(iptables_blocks_port(rules, "tun0", 30022), Some(false));
        }

        #[test]
        fn no_input_policy_line_is_inconclusive() {
            // Not "clear": we know nothing, so the caller must try nft instead of
            // reporting a firewall that lets everything through.
            assert_eq!(
                iptables_blocks_port("-P OUTPUT ACCEPT\n", "tun0", 30022),
                None
            );
        }

        #[test]
        fn a_drop_rule_for_the_port_is_not_an_accept() {
            let rules = format!(
                "{UFW_DENY_ALLOWING_22}-A ufw-user-input -p tcp -m tcp --dport 30022 -j DROP\n"
            );
            assert_eq!(iptables_blocks_port(&rules, "tun0", 30022), Some(true));
        }

        #[test]
        fn nft_deny_policy_without_the_port_blocks() {
            let ruleset = "\
        table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname \"lo\" accept
		ct state related,established accept
		tcp dport 22 accept
	}
}
";
            assert_eq!(nft_blocks_port(ruleset, "tun0", 30022), Some(true));
            assert_eq!(nft_blocks_port(ruleset, "tun0", 22), Some(false));
        }

        #[test]
        fn nft_accept_policy_is_clear() {
            // ufw disabled leaves the chains in place with an accept policy.
            let ruleset = "\
        table ip filter {
	chain ufw-before-input {
		type filter hook input priority filter; policy accept;
	}
}
";
            assert_eq!(nft_blocks_port(ruleset, "tun0", 30022), Some(false));
        }

        #[test]
        fn nft_tun_wide_accept_clears_it() {
            let ruleset = "\
        table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname \"tun0\" accept
	}
}
";
            assert_eq!(nft_blocks_port(ruleset, "tun0", 30022), Some(false));
        }

        #[test]
        fn nft_without_an_input_chain_is_inconclusive() {
            let ruleset = "table ip nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t}\n}\n";
            assert_eq!(nft_blocks_port(ruleset, "tun0", 30022), None);
        }

        #[test]
        fn warning_names_the_port_mapping_and_the_fix() {
            let v = would_block(Manager::Ufw, "tun0", 30022);
            let msg = v.warning(30022).expect("blocked verdict warns");
            assert!(msg.contains("ufw allow in on tun0 to any port 30022 proto tcp"));
            assert!(msg.contains("30022"));
            assert_eq!(Verdict::Clear.warning(30022), None);
            assert_eq!(Verdict::Unknown.warning(30022), None);
        }

        #[test]
        fn the_iptables_fix_matches_the_family_ssh_listens_on() {
            // Mesh SSH binds the v6 address only, so `iptables` is not the ruleset
            // that can drop the connection and would not be the fix to print.
            assert!(
                Manager::Iptables
                    .fix_command("tun0", 30022)
                    .starts_with("ip6tables -I INPUT -i tun0")
            );
            // ufw covers both families from one command, so it names neither.
            assert_eq!(
                Manager::Ufw.fix_command("tun0", 30022),
                "ufw allow in on tun0 to any port 30022 proto tcp"
            );
        }
    }
}
