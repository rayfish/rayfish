### Security

- `ray firewall accept` keeps the suggested rules that you accepted before. It no longer removes them, deny rules included.
- Inbound firewall rules now match paired devices. A rule that names a device or its user applies to that device, and an exclusion of either one excludes it.
- Suggested rules now apply in a useful order. A rule that names a peer comes before a rule for any peer, and a deny comes before an allow. A deny for one peer is no longer hidden by an allow for everyone.
