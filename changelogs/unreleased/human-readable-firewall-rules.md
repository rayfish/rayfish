### Changed
- `ray firewall pending`, `ray firewall show`, and `ray firewall test` now describe firewall rules in plain English (for example `allow tcp traffic on ports 8080, 1234 from userA and userB in work`), collapse matching pending rules into a top-level summary, resolve local aliases alongside peer hostnames, and label unresolved identities as `unknown peer`.
