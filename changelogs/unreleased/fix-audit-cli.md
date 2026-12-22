### Security

- Tab completion no longer offers a peer name that the shell could run as a command. It offers the short id of the peer instead.
- `ray gui` no longer puts its access token on the browser command line, where other local users could read it.
- The `kick` confirmation and `admin list` escape control characters in peer names.
- `ray status` escapes control characters in the reason a peer gives to deny a connection.
- A network named like a top-level domain can no longer take over public names with `dns=on`. A public name now wins over a `<host>.<network>` peer name.

### Fixed

- The console in `ray gui` no longer waits for input on the terminal. A `kick` that needs a confirmation is cancelled at once, and `pair backup` and `pair restore` are refused unless they use 1Password.
- `ray gui` shows why it refused a command, and large or non-ASCII output no longer breaks a request.
- `ray join --group` now says that it did not assign the group when the join waits for approval.
- The expiry of a new invite is shown in full, for example `36h` and not `1d`.
- `--json` now prints JSON for `connect`, `invitations accept`, `exit-node none` and `pair backup`.
- Windows app: a click on a peer without a hostname copies its address, not a domain that does not exist.
- Windows app: the tray state stays current while the window is closed.
- The Devices tab of `ray gui` lists your managed machines.
- `ray gui` checks that the rule did not move before it removes a firewall rule.
- The command suggestions in `ray gui` and the QR code hint of `ray invite` are commands that work.
- Windows app: Decline on a connection request no longer blocks the peer.
- Linux hosts where rayfish writes `/etc/resolv.conf` pick up the DNS servers of a new network, also with NetworkManager, and `ray down` restores them.
- Repeated lookups of one name no longer fail when the only DNS upstream is on the loopback address, as on Android.
- A hostname that two of your networks hold now goes to the network you joined first, every time.
- `ray update` and auto-update run the new binary once before they replace the old one, and refuse an update that does not start.
- The Windows install script keeps `%SystemRoot%` and other variables in the system PATH.
- Android and iOS: a DNS lookup no longer wakes idle mesh links.
