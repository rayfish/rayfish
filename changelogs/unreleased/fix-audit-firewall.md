### Security

- `ray firewall accept` keeps the suggested rules that you accepted before. It no longer removes them, deny rules included.
- Inbound firewall rules now match paired devices. A rule that names a device or its user applies to that device, and an exclusion of either one excludes it.
- Suggested rules now apply in a useful order. A rule that names a peer comes before a rule for any peer, a rule for fewer ports comes before a rule for more, and otherwise a deny comes before an allow. A deny for one peer is no longer hidden by an allow for everyone.
- `ray exit-node disallow` and `ray firewall ssh deny` now remove a paired device that is offline. They report an error if no entry matched, and no longer report success while the access stays.
- When a network withdraws a suggested allow rule, the rule is now removed also on nodes that accept rules by hand. A peer that the rule excludes is now excluded when it joins. Deny rules stay until you remove them.
- When you leave a network, or it is destroyed, its suggested rules are now removed. A later network with the same name does not get them. Your own rules stay.
- A suggested rule such as `any:443` or `icmp:8` no longer drops the port and opens everything. `ray firewall suggest` and `ray apply` now reject it.
- A macOS or FreeBSD exit node now notices new addresses and local networks within 30 seconds after a network change. Before, a client could reach them.
- A Linux exit node now also refuses traffic to local IPv6 networks that it knows only from a route, for example with DHCPv6.

### Fixed

- `ray firewall add --proto icmp --port N` is now an error. Before, it added a rule that never matched.
- An idle TCP connection now receives data for 2 hours 4 minutes after traffic went in both directions. Before, the data was dropped after 5 minutes.
- An exit node client now receives ICMP errors about its own connections, so traceroute, closed UDP ports and path MTU discovery work.
- A Linux exit node no longer restores forwarding settings that it saved before a reboot, for example after a power loss.
