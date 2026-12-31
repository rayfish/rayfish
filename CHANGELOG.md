# Changelog

All notable changes to Rayfish are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.25] - 2026-12-31

### Changed

- Relays you set with `ray config set relay` are now used on their own. The default relays take over only while none of yours accepts a connection, and Rayfish keeps trying yours again. Before, both were in one pool and the one with the lowest latency won. `--replace` still turns the default relays off completely.
- `ray requests`, the `ray connect` lists, paired devices and managed networks now appear in a fixed order.

### Fixed

- A device you linked with `ray connect` no longer becomes unreachable for up to a few minutes at a time when it reconnects.
- A disk error while the daemon reads its identity key, a saved network, its invites or its SSH host key no longer makes it replace the file with a new one. It now reports the error and keeps the file.
- When you have set a relay of your own, your device no longer stays on a default relay that is blocked on your network. Set your relay on every device: a device without it is still reached through the default relays.
- The `ray kick` table lines up when a member name has non-ASCII characters.
- Rayfish now opens a port on home routers that answer UPnP requests slowly, which lets more peers connect directly instead of through a relay.

## [0.5.24] - 2026-12-26

### Added

- `ray connect cancel <peer>` stops retrying a connect request you sent.
- `ray rootless --no-proxy-auth` to disable username/password authentication on the rootless SOCKS5 and HTTP proxies.
- Environment variable configuration for `ray rootless` (`RAYFISH_SOCKS5`, `RAYFISH_HTTP`, `RAYFISH_NO_PROXY_AUTH`, `RAYFISH_FORWARD`, `RAYFISH_EXPOSE`).

### Changed

- `ray connect` no longer gives up after an hour. It keeps retrying every 30 minutes until the peer approves or denies the request, also when the peer is offline when you ask, and across daemon restarts. `ray connect list` shows the requests you sent and what their last attempt ran into.
- `ray up --controller` and `ray controller add` now accept multiple enrollment tickets (repeatable or comma-separated) to enroll a machine with several controllers in one command.

### Fixed

- Android 10 and later: with the VPN on, the phone no longer treats every connection as metered. On Wi-Fi it counts as unmetered again, so app updates, backups and other Wi-Fi-only downloads run. Mobile data still counts as metered.
- macOS: the app no longer crashes when two connection requests have the same short ID.
- macOS: removing a firewall rule no longer removes a different rule when the list changes during the confirmation.
- macOS: an error message no longer disappears at the next status update.
- iOS: a file offer no longer disappears when the folder for it cannot be created.
- macOS: installing the shell command keeps a symlinked configuration file and no longer removes lines after an incomplete block.
- macOS and iOS: turning the VPN off while it starts no longer leaves the node running.
- Android: Rayfish now restarts after an identity restore is cancelled or replaces an identity.
- Android: an identity backup that cannot be written is now reported and no longer leaves an empty file.
- Android: a second share no longer stops the background send of the first one.
- Android: an always-on VPN now comes back after the system restarts the app.
- Android: the share sheet and the quick settings tile no longer create an identity before you can restore a backup.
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
- `ray firewall add --proto icmp --port N` is now an error. Before, it added a rule that never matched.
- An idle TCP connection now receives data for 2 hours 4 minutes after traffic went in both directions. Before, the data was dropped after 5 minutes.
- An exit node client now receives ICMP errors about its own connections, so traceroute, closed UDP ports and path MTU discovery work.
- A Linux exit node no longer restores forwarding settings that it saved before a reboot, for example after a power loss.
- `ray leave` on a paired device now removes that device from the network, not your primary device.
- Devices that join at the same moment with the same name now get different hostnames.
- `ray down` or a service stop during a slow `ray up` now waits for it, so DNS and listeners do not stay configured on standby.
- `ray admin <network> list` now works without root or operator rights.
- A managed machine whose hostname looks like the start of another machine's id is no longer reported as ambiguous.
- The daemon no longer spins on the CPU and floods its log when it cannot accept a local client, for example when it runs out of file descriptors.
- Mesh SSH commands keep `$` characters unchanged on hosts with systemd 258 or later.
- A mesh SSH command without a terminal runs in its own process group. `kill 0` in it no longer signals rayfish or other sessions, and a signal or disconnect reaches the whole command.
- Forwarded connections through mesh SSH (`-L`, `-D`, `-R`, unix sockets, agent) end when the SSH connection ends.
- Mesh SSH listeners and forwards no longer use a full CPU core when a connection cannot be accepted.
- On Windows, a client that resets its connection early no longer stops the SSH server or a reverse forward.
- On Windows, a mesh SSH command that does not read all of its input reports its own exit status instead of failing.
- Rootless mode no longer reports "userspace connection limit reached" after many short connections.
- Fixed intermittent early disconnects when forwarding Unix sockets over SSH on macOS.
- A coordinator that was offline for a long time publishes its network again when it is back online. Before, it stopped after 12 failed attempts until a restart or a roster change.
- Fixed new mesh TCP connections timing out for up to a few attempts after `ray rootless` restarts. Outgoing connections now start from a random source port, so they do not collide with connections that the other machine still holds from the previous process.
- Fixed peers being unreachable for up to half a minute after a node crashed or was killed and came back. The other machine kept the dead connection and turned away most new ones until it expired. It now accepts the new connection. Update the machines that stay up, not only the one that restarts.
- A restarted coordinator now brings its networks up at once instead of waiting until their discovery record is published again.
- Fixed the Linux and FreeBSD daemon's IPC directory (`/var/run/rayfish`) staying `0700` when the service runs under a hardened `UMask=0077`, which locked unprivileged `ray` commands and the configured operator out of the socket. The system directory is now always set to `0755` on start (and by `ray daemon --cleanup`); reachability is not an access-control layer, so restrict access with the operator grant instead.
- Fixed Magic DNS timeouts and lost peer traffic on Linux kernels built without IPv6 multiple routing tables.

### Security

- macOS: a local user can no longer use the incoming files directory to take ownership of a system file.
- Android: a `rayfish://` link now asks you to confirm before it pairs this device or joins a network.
- Android: another app can no longer make Rayfish send its own private files to a peer.
- Android: crash reporting no longer sends file names or peer names with its log lines.
- iOS: a `rayfish://` link now asks you to confirm before it pairs this device or joins a network.
- Tab completion no longer offers a peer name that the shell could run as a command. It offers the short id of the peer instead.
- `ray gui` no longer puts its access token on the browser command line, where other local users could read it.
- The `kick` confirmation and `admin list` escape control characters in peer names.
- `ray status` escapes control characters in the reason a peer gives to deny a connection.
- A network named like a top-level domain can no longer take over public names with `dns=on`. A public name now wins over a `<host>.<network>` peer name.
- A local user can no longer exhaust the daemon's file descriptors by attaching too many of them to a request.
- A connect request with an unusual hostname can no longer stop the daemon when you approve it. Invalid hostnames in requests are now ignored.
- One sender can no longer block incoming file offers for everybody else. A sender has a limit of waiting offers, unknown senders make way when the list is full, and a sender retries an offer that found no room.
- Long names and types in file offers are cut, so that they cannot break `ray files`.
- A canceled file send is no longer offered to the peer by a delivery that was already running. When the offer is on its way at that moment, the reply says so.
- A local user can no longer get ownership of another file by replacing a directory while a received file is saved.
- Auto-accept without `download-user` no longer follows a link in the download directory path into another user's directory. Links that only root can create still work. So do a user's links to their own directories, unless they are in a directory that others can write to.
- Sending a file that changes while it is read, such as a log, no longer offers a size that the receiver then refuses.
- A send that the peer received but never confirmed is now listed in `ray files`, and `ray files cancel` removes it.
- `ray pair` no longer waits forever for a primary device that does not answer, and a silent pairing connection is dropped.
- Restoring an identity no longer stops halfway when the backup holds a destroyed network or an invalid entry. Destroyed networks are skipped and named, and a refused backup changes nothing.
- `ray apply` keeps the root SSH grant of a peer that also has a grant for any non-root account.
- `ray firewall accept` keeps the suggested rules that you accepted before. It no longer removes them, deny rules included.
- Inbound firewall rules now match paired devices. A rule that names a device or its user applies to that device, and an exclusion of either one excludes it.
- Suggested rules now apply in a useful order. A rule that names a peer comes before a rule for any peer, a rule for fewer ports comes before a rule for more, and otherwise a deny comes before an allow. A deny for one peer is no longer hidden by an allow for everyone.
- `ray exit-node disallow` and `ray firewall ssh deny` now remove a paired device that is offline. They report an error if no entry matched, and no longer report success while the access stays.
- When a network withdraws a suggested allow rule, the rule is now removed also on nodes that accept rules by hand. A peer that the rule excludes is now excluded when it joins. Deny rules stay until you remove them.
- When you leave a network, or it is destroyed, its suggested rules are now removed. A later network with the same name does not get them. Your own rules stay.
- A suggested rule such as `any:443` or `icmp:8` no longer drops the port and opens everything. `ray firewall suggest` and `ray apply` now reject it.
- A macOS or FreeBSD exit node now notices new addresses and local networks within 30 seconds after a network change. Before, a client could reach them.
- A Linux exit node now also refuses traffic to local IPv6 networks that it knows only from a route, for example with DHCPv6.
- A kicked member no longer gets its link back from a reconnect that was already pending.
- `ray invite revoke` on a single-use invite now also stops the other online coordinators from accepting the code.
- An invite bound to a hostname (`ray invite --hostname`) can now only be redeemed on the coordinator that created it, so another coordinator cannot admit its holder under a different name.
- A stranger asking to join can no longer use its name to be approved in place of another device, or write terminal control codes into `ray requests` and `ray connect` lists.
- `ray admin add` now refuses a name that is one member's hostname and also another member's alias or id, so a renamed member cannot receive the network key in its place.
- A paired device can no longer claim its owner's identity in a mesh hello and receive traffic sent to the owner's address.
- `ray controller revoke` now removes the SSH access that controller granted. Grants applied before this version are removed once no controller remains.
- `ray report` and the logs in its bundle now show network keys in short form, so attaching it to a public issue does not hand out a way to join.
- A mesh SSH grant for a hostname no longer matches a peer whose identity only starts with that name. A rule written by hand with a short identity must now use the full identity.
- A peer that accepts a request for the member list and never answers can no longer stop other members from applying a roster change, such as a kick.
- A coordinator that restarts no longer restores a member list older than the last one it published, which could bring back removed members.
- A peer can no longer break `ray files` with a very long reason for a declined file.

## [0.5.23] - 2026-12-18

### Changed

- `ray firewall pending`, `ray firewall show`, and `ray firewall test` now describe firewall rules in plain English (for example `allow tcp traffic on ports 8080, 1234 from userA and userB in work`), collapse matching pending rules into a top-level summary, resolve local aliases alongside peer hostnames, and label unresolved identities as `unknown peer`.
- The macOS app marks a peer with a slow or lossy connection by showing its name in yellow, with the reason on hover, instead of a banner.

### Fixed

- The macOS app's bundled `ray` CLI now directs users to open Rayfish and connect instead of printing `sudo ray up` or managing a launchd service, and refuses `ray update` so it cannot overwrite the signed app bundle binary.
- CLI `sudo` hints now print a quoted absolute executable path whenever bare `sudo ray` would not resolve to the running binary (such as shell aliases or binaries outside standard `sudo` PATH directories).

## [0.5.22] - 2026-12-16

### Added

- Linux: `.deb` and `.rpm` packages for x86_64 and aarch64 on every release. They install `ray` to `/usr/bin` with its systemd unit; upgrading restarts a running daemon, and removing the package stops it.
- macOS app: a coordinator can right-click a peer and choose "Make coordinator..." to grant it the network key.
- `ray v4-bridge` shows which ports the IPv4 listener bridge carries and the host IPv4 address bridged connections come from, so a service can allowlist it. `--json` gives the same for scripts.

### Changed

- `ray firewall pending` names the machine each suggested rule applies to, and says what traffic it covers (`all traffic`, `tcp 22`) instead of bare protocol and port columns.

### Fixed

- Space out retries after failed peer handshakes and keep using connected networks when another network times out.

### Performance

- iOS: eliminate excessive idle wakeups and battery drain in the VPN tunnel extension caused by Sentry's background frame and watchdog tracking.

## [0.5.21] - 2026-12-06

### Changed

- Android: the Join button on a network invitation shows a spinner while the join is in progress.
- iOS: joining with a code keeps the sheet open with a spinner until the join finishes.
- Updated the networking stack to iroh 1.6.
- A custom relay URL with a path, such as `https://relay.example.com/prefix`, is now read as `https://relay.example.com/prefix/`, so the relay's own paths go under that prefix.
- macOS: the Join button on a network invitation shows a spinner while the join is in progress.

### Fixed

- Checking for updates during a release build no longer fails with an error before all platform assets and macOS appcasts are uploaded.
- The macOS menu bar menu shortens long network and device names, so the connection switch stays aligned at the right edge.
- The macOS menu says "1 device" instead of "1 devices".

### Security

- A device removed with `ray unpair` on one network can no longer regain its owner's identity, and the firewall and SSH rights that come with it, by joining or reconnecting to another network on the same coordinator.
- Windows: the service now limits how many local connections and `ray logs` streams it serves at once, and gives up on a client that stops reading its reply, as it already did on Linux and macOS. A local user could otherwise tie up the service with connections it never finished.

### Performance

- Lower latency under load: when a transfer fills a slow link, Rayfish now notices the queue building and backs off instead of filling it. On a 100 Mbit/s link with 40 ms round trip, ping during a download dropped from about 200 ms to about 50 ms at nearly the same speed.
- Traffic that does not slow down, such as a UDP flood, no longer fills the send queue for everything else. With a 150 Mbit/s flood on a 100 Mbit/s link, ping lost about 4% instead of 40% and waited about 140 ms instead of 820 ms.
- Less CPU per packet: the daemon no longer records a log span for every UDP packet it sends. On a 2-vCPU server this raised throughput by about 11% and cut CPU per Gbit/s by about 13%.

## [0.5.20] - 2026-12-01

### Added

- `ray admin <network> cancel <peer>` to cancel a queued admin grant before it is delivered.
- Local network groups (folder-style organization) on this device: create, rename, delete, and list groups via `ray group`, assign or unassign networks (`ray group assign <network> <group>`, `ray group unassign <network>`, `ray create/join --group`), and browse collapsible folders across `ray status`, the web dashboard, Windows, macOS (window, menu bar, and firewall sidebar), iOS, and Android.
- Networks and groups now record a local `created_at` timestamp and sort by creation order by default across the CLI and all UIs.
- `ray ssh allow '*' <peer>` (and `ray ssh deny '*' <peer>`) to authorize mesh SSH across all shared networks, including before any network is joined.
- `ray ssh allow <network> <identity>` now accepts a full peer identity before that peer has joined the network.

### Changed

- `ray admin <network> add <peer>` now queues grants durably when the peer is not currently connected and delivers them asynchronously once a connection is established. `ray admin <network> list` shows member hostnames/aliases and marks queued grants as pending.
- Local aliases set with `ray alias` now resolve in `ray identityof`, `ray admin`, other network-scoped peer commands, and shell tab completion.

### Fixed

- Retried hostname renames (`drain_pending_rename`) now wait for the coordinator's stream reply before dropping a newly dialed connection so the rename is not cut off before the coordinator reads it.
- Connection requests now show the requester's machine name instead of only a hex id, even when `ray connect` was run without `--hostname`.
- Starting Rayfish no longer waits several seconds per network for the Mainline DHT when the discovery relay has already answered.
- macOS: joining a network from an invitation or a code no longer fails with a timeout when the coordinator takes more than 10 seconds to admit you.
- macOS: hovering over a peer row no longer changes its height.

## [0.5.19] - 2026-11-26

### Fixed

- The macOS app no longer crashes on launch when connecting.

## [0.5.18] - 2026-11-26

### Added

- Run `ray config set mesh-offload off` and restart the Linux daemon to disable TUN offload and mesh QUIC UDP segmentation together.
- Add a top-level Firewall view across desktop (macOS, Windows, `ray gui`) and mobile (iOS, Android) with a per-network rule view, a general view for cross-network rules and default policies, coordinator suggestion review, per-network auto-accept toggles, and quick rule presets.
- Add direct `+ Rule` peer actions and per-network Firewall shortcuts on network cards so rules can be scoped to a network or peer in one step.

### Changed

- Publish and discover networks and peers through the Mainline DHT as well as
  HTTPS, so discovery can continue if the default HTTPS server is down.
- The benchmark suites and performance results now live in [Rayfish benchmarks](https://github.com/rayfish/benchmarks).
- You can now send one person invites to many networks at once. Someone who
  shares no network with you holds one pending invite from you; the rest wait
  and arrive automatically once they accept it. People you already share a
  network with can hold up to 64 pending invites from you.
- Improve UI comfort for large meshes with collapsible network cards, network and peer search filters, an active-only peer filter in Devices, compact `•••` network action menus that tuck destructive actions out of the primary header, and immediate copy feedback.

### Fixed

- Linux exit nodes detect uplinks that use policy routing or split default routes
  and reject unreachable defaults.
- macOS: validate network and Mac names while typing, explain invalid names
  beside each field, and keep create/join errors visible until editing or retrying.
- macOS: show network errors without internal Swift type names and escaping.
- Exit-node status lists IPv4 and IPv6 capabilities, marks unsupported families
  as blocked, and says when traffic still goes out directly.
- Daemon shutdown releases its startup lock even when a subprocess inherits the
  lock descriptor, allowing an immediate restart.
- The macOS app can save received files to Downloads and other protected
  folders. Auto-accepted files move to Downloads when the app is open.
- Choosing Replace when accepting a file replaces the existing copy.
- Confirm the signed roster before reporting a successful admin grant, so a
  coordinator can stop after handing over responsibility.
- An invite sent past the recipient's limit is no longer refused for good. The
  sender keeps retrying it until it expires, so it lands once the recipient
  has room.
- The first Linux mesh transfer recovers faster when the network card rejects UDP segmentation offload.
- SSH commands run with a terminal now deliver their final output even when the client reads slowly.

### Performance

- The `fq-codel` forwarding engine lets QUIC queue about 3 ms of traffic instead of a fixed 16 KiB, which raises its throughput on fast links by roughly a quarter while keeping latency on slow links where it was.
- Linux peers use TUN offload and QUIC UDP segmentation together to improve throughput. If the kernel rejects segmented UDP sends, existing connections fall back to single datagrams.
- Release builds use link-time optimization, which makes forwarding about 12% faster and the binaries about a quarter smaller.

## [0.5.17] - 2026-11-19

### Added

- `ray config set tcp-congestion bbr` selects BBR for Linux mesh TCP routes
  after restart, with the system policy retained when BBR is unavailable.
- `ray config set quic-window-mib` controls the outer QUIC congestion-window
  ceiling (1-256 MiB, default 16), independently of reliable-stream flow control.

### Fixed

- On Wi-Fi networks that rewrite DNS answers, such as some hotel or venue
  filters, devices now join the mesh. Rayfish looks up its relays over
  encrypted DNS first and uses the network's DNS only if that fails.

- SSH: preserve command exit statuses before closing channels, avoiding
  intermittent failures in reused connections and pipelined commands.

- macOS: retry promptly when login starts the VPN before the network is ready,
  instead of waiting 90 seconds after a failed start.

- Prevent FQ-CoDel from reordering IPv6 fragments and causing packet loss
  during large UDP transfers.

- Linux with cgroup v2: keep Tailscale's system service from using the Rayfish
  mesh as a direct transport path, without blocking other services that reuse
  its packet mark.
- Repeated background failures now back off and stop retrying, reducing battery use.

- Keep complete packets when a tunnel's MTU is raised after startup.

### Performance

- Reliable transfers can use more bandwidth on high-latency paths without
  opening extra QUIC streams.

## [0.5.16] - 2026-11-05

### Added

- macOS: install the bundled `ray` command and tab completion in fish from the app.
- `rayfish_peer_spurious_congestion_events` exposes loss declarations later
  contradicted by acknowledgements, counted as events on the selected path.

### Changed

- Linux TUN TCP/UDP segmentation and receive offloads are temporarily disabled.
- Diagnostics distinguish TUN TCP/UDP offload from mesh QUIC segmentation offload.
  The TUN metrics are now `rayfish_tun_tcp_offload_enabled` and
  `rayfish_tun_udp_offload_enabled`; mesh QUIC has its own
  `rayfish_mesh_quic_segmentation_offload_enabled` metric.

### Fixed

- Large transfers over the mesh no longer stall as readily during traffic bursts.
- macOS partial DNS no longer adds `.ray` to short-name searches.
- Linux partial DNS no longer adds `.ray` when the existing search list is long.

## [0.5.15] - 2026-11-03

### Fixed

- Linux connections could stall during bursts of mesh traffic on some paths.

## [0.5.14] - 2026-11-02

### Added

- An accepted file whose download is interrupted (the sender drops off, or the
  laptop sleeps) now resumes by itself where it stopped, with no second
  `ray files accept`. It shows as transferring with the reason in `ray files`,
  keeps retrying for up to a day without progress, and stops at once if the
  sender no longer has the file. A daemon restart picks it up again into the
  same folder. `ray files cancel-transfer` stops it and puts the offer back in
  the queue.

### Changed

- macOS: connection latency appears on each peer instead of a global slow connection warning.
- Under `--json`, commands that print a daemon confirmation now print
  `{"message": ...}`, and `ray invite`, `ray pair` and the `ray files`
  settings commands print JSON. `ray status --json` exits non-zero with the
  error on stderr when the daemon is down or refuses the connection.
- `ray pair <ticket>` with a subcommand is now an error.
- IPv4 exit nodes now use Mullvad's range, so their addresses no longer look
  like part of your own networks: a client's tunnel gets `10.64.0.2` instead of
  `192.0.0.2`, and an exit node hands out `10.65.0.0/16` instead of
  `198.19.0.0/16`. A route broader than that pool, such as `10.0.0.0/8`, no
  longer turns IPv4 exit off. Old and new versions still work together in
  either role, and existing address leases are kept.

### Fixed

- Linux exit nodes forward IPv4 traffic when the host firewall blocks forwarding by default.
- macOS: keep the mesh and DNS route available while an exit node is selected.
- Files sent together no longer sit as offered for minutes when some were queued
  while the first ones were still being delivered.
- Joining a network twice under two names at once, or while the daemon was
  restoring it under its saved name, no longer brings it up twice. The second
  join is refused, and leaving the network no longer cuts off a second copy.
- A peer that leaves and rejoins a network under a new name no longer keeps
  answering Magic DNS under its old name.
- After a restart, a member no longer deletes a saved network when someone
  replays an old network record from before it joined.
- On a network with several coordinators, a member reconnecting to one that
  has not yet caught up no longer rolls back to its older roster and then
  ignores the newer one.
- A received file is flushed to disk before it is reported as saved, so a
  power loss right after cannot leave an empty file in its place.
- A received file whose name is too long for the disk (as macOS allows) is
  saved under a shortened name instead of failing after the whole download.
- On Windows, a received file named like a port device with a superscript
  digit (`COM¹.txt`) is saved as a normal file, and a long name that needs a
  device prefix still fits once numbered.
- A file offer whose real size differs from the size it claims now fails as
  soon as the download starts, instead of filling the disk with a larger file.
- A receive that gives up after a few minutes without progress says so,
  instead of "gave up after 0 hours".
- A receive cut short by a crash or power loss no longer leaves a hidden
  `.rayfish-*.part` file in the download folder for good: receiving the same
  offer again replaces it.
- A send that finished after the recipient restarted no longer shows as done
  with an "interrupted" note in `ray files`.
- A daemon that stops just after saving a received file no longer saves it a
  second time, as `name (1)`, when it starts again.
- On a network with several coordinators, a coordinator that created the
  network or restarted now picks up changes another coordinator makes, instead
  of missing them until something else prompted a refresh.
- `ray firewall ssh off` now succeeds in rootless mode instead of being
  refused. `ssh on` still fails there, with a message saying mesh SSH is
  unavailable in rootless mode.
- macOS: saving a file returns as soon as the download starts, with progress in
  the file list, instead of reporting a timeout after five minutes while the
  download kept going.
- With an exit node selected, a `dns-upstreams` replacement naming only
  Rayfish's own resolver address no longer sends lookups to the system
  resolvers outside the tunnel. They go to public resolvers through the exit.
- Magic DNS forwards a query with a large EDNS buffer size unchanged apart
  from that size, so its EDNS version and any TSIG or SIG(0) signature
  survive the trip upstream.
- A peer that an older coordinator named past 63 characters (a long name
  plus `-1`) is left out of Magic DNS with one warning in the log, not one on
  every roster update. `ray hostname` on that peer gives it a name that
  resolves.
- A send whose download was interrupted now shows in `ray files` on the
  sender as still in progress, with a note, instead of failed and then gone a
  minute later. It shows as done once the recipient finishes it, and as
  offered again if the recipient does not resume it within a day.
- Android: a received file is moved to Downloads from a folder of its own, so
  one whose name was already taken in the app's storage no longer moves the
  older file instead. Accepting a file stops after two minutes without
  progress rather than waiting up to a day; accepting it again carries on
  from where it stopped.
- Windows: a file accepted by a process running as SYSTEM into a folder it
  named resumes after a daemon restart instead of downloading again and then
  being refused.
- Accepting a file into a folder it cannot be saved in now fails right away,
  before anything downloads. On macOS, where accepting returns as soon as the
  download starts, a bad folder used to cost the whole download and then put
  the file back in the list without saying why.
- A file receive that is canceled, or stopped by a daemon restart, while the
  file is being written no longer leaves a truncated file under the file's
  name. The file is written under a hidden temporary name and appears under
  its own name only once complete, without replacing a file that is already
  there.
- A received file whose delivery could not be recorded is no longer put back
  in the queue while showing as done, where accepting it again downloaded a
  second copy. The receive fails with a message naming where the file was
  saved.
- A member whose coordinator handshake failed partway through a restart now
  picks up roster and firewall changes as they happen, instead of waiting for
  the next poll.
- `ray create --tor` and `ray join --tor` now use Tor (after a daemon restart)
  instead of silently ignoring the flag, and fail on builds without Tor. A
  `--tor` join still waiting for approval keeps Tor across a restart, and a
  repeated `ray join` for a queued network says a request is already queued.
- Members resumed at startup apply roster and firewall updates as soon as a
  peer pushes them, instead of waiting for the next poll.
- Roster updates learned by polling now update `.ray` names and routes, an
  older signed roster can no longer roll back a newer one, and a node removed
  from a network leaves it.
- A failed roster fetch no longer blocks the same update from applying later.
- Joining a network while it is being restored no longer leaves two copies of
  it running, and a closed-network join retries once per network.
- `ray join` for a network already joined under another name is refused
  instead of taking over the live network's connections.
- A promoted co-coordinator now prunes expired ephemeral members.
- A network running an incompatible mesh version is flagged after a restart.
- Concurrent firewall edits no longer drop rules.
- Coordinator changes that could not be saved now say so. Minting a reusable
  key or granting admin fails; accepting a request, revoking a reusable key or
  suggesting firewall rules takes effect and warns that publishing will be
  retried.
- One unreadable destruction proof no longer stops republishing the others.
- A stalled peer stream no longer blocks that peer's connection.
- File auto-accept and `ray status` follow pairing and unpairing without a
  restart.
- `ray hostname` reports a failed save.
- `ray report` no longer stalls the daemon, and logs stay within the size cap.
- Ambiguous or empty short peer ids are rejected instead of picking a peer.
- `ray connect` runs one retry per peer and completes after the approver
  restarts.
- Mobile: rebuilding the node no longer leaks the previous one.
- PTR lookups keep working for a peer shared by two networks.
- Large forwarded DNS replies are truncated instead of dropped.
- macOS: IPv6 DNS upstreams are used.
- macOS and FreeBSD: an exit node re-enables pf after an unclean shutdown.
- macOS: one failed SSH connection no longer ends the helper's other sessions.
- SSH sessions start in `/` when the user's home directory is missing.
- Rootless proxies and the IPv4 bridge keep listening after accept errors, and
  the bridge caps connections per port.
- Metrics stop exporting peers that left.
- Android: reading status while stopped no longer creates an identity.
- `ray gui` no longer hangs on commands with large output.
- `ray open` join links auto-accept own-device files, like `ray join`.
- `ray apply` exits non-zero on failed steps, keeps live suggestions when they
  cannot be read, and rejects nested groups.
- `ray ephemeral` exits non-zero on an invalid duration, and durations that
  overflow are refused.
- A refused daemon socket is reported as "not authorized" rather than "not
  running", and the hint names `sudo ray up`.
- Windows: `ray send` exits non-zero on an unexpected daemon reply.
- Linux and Windows: `ray stop` fails when the service manager cannot stop the
  service. `ray uninstall` requires root.
- The firewall pending picker opens only on a terminal.
- Tab completion no longer creates or migrates config.
- `ray files accept -o <dir>` resolves a relative directory against the
  current directory.
- A peer renamed to an invalid name no longer keeps answering PTR lookups.
- A join or restore that loses the race to an already running copy of the
  network no longer applies its own roster, which could overwrite the running
  network's saved state or make it leave.
- A device paired or unpaired while the daemon runs now handles pushed roster
  updates under its current pairing, so it unpairs itself as soon as its
  primary revokes it instead of only at the next poll.
- A kick message no longer makes a member leave on the strength of an old
  roster served from discovery, such as one from before it joined. The member
  leaves only when a roster newer than its own drops it.

### Security

- `ray files`, `ray send` and other commands show control characters and bidi
  overrides in names a peer sent as visible escapes, so a file name can no
  longer rewrite or retitle your terminal.
- A managed machine only lets its controller remove it from networks that
  controller coordinates, and only joins a network when that controller is one
  of its coordinators and admits the machine itself. Before, a controller could
  make it leave any network, or join one it did not run with an invite meant
  for someone else.
- Received files whose names would leave the download directory are refused.
- Only root can ask the daemon to send a file by path, so operators cannot
  read files they have no access to.
- Peer hostnames must be a single valid DNS label, so a member cannot claim a
  name such as `web.prod` and take over another network's `.ray` name.
- Received files only go into a directory the accepting user owns, never
  through a link, and never over an existing file (the new one is saved as
  `name (1).ext`). Only root can set `download-dir` and `download-user`.
- File auto-accept no longer follows a link in the configured download
  directory to a directory its user does not own. A user who replaced their
  `~/Downloads` with a link to `/etc` (or a junction to `System32` on Windows)
  could have the daemon create a file there and hand it to them. A configured
  directory reached without links works as before, whoever owns it.
- A member no longer takes another member's name from that member's own
  claim. Names in the roster and Magic DNS come only from what the coordinator
  signed, so a peer cannot make others resolve it under a name it chose.
  Renames still show up once the coordinator accepts them.
- Windows: `ray files accept` only saves into a directory the accepting user
  can write to, instead of anywhere the service account can. It never follows
  a link at the file name and never overwrites an existing file. Characters
  Windows reserves in a received file name, such as `:`, become `_`.
- Anyone who knows a network's id can no longer make its members repeat
  config writes and roster messages by resending the network's current signed
  record. A copy no newer than the one already applied is ignored.

## [0.5.13] - 2026-10-31

### Added

- Windows: manage SSH access below Mesh SSH, with network, peer, and local
  account choices, plus editing and removal of saved access rules.
- Windows: a dedicated Firewall page manages mesh rules and inbound/outbound
  defaults. Settings includes a mesh SSH toggle.
- Windows: embedded mesh SSH supports local-account PowerShell terminals,
  command execution, and TCP forwarding. SFTP uses the Windows OpenSSH helper
  when installed.
- Windows: the installer creates a desktop shortcut with the Rayfish icon.
- The macOS menu bar can select an advertised exit node and route IPv4, IPv6,
  and DNS through the packet tunnel, or restore a direct connection.

- Desktop daemon exit nodes support IPv4 alongside IPv6, including gateways
  with only an IPv4 internet connection.

### Changed

- Windows: Advanced settings use a compact disclosure row.
- Windows: the desktop app follows the macOS app's layout, dark theme, fonts,
  and network cards, without requiring WebView2.
- While an exit node is selected, the LAN, Docker networks and other VPNs stay
  reachable directly, and SSH sessions to the client's own address keep
  working. Only new connections to the internet outside the tunnel are
  blocked.

- New installs default Magic DNS to `partial`: only `.ray` names resolve, and
  the host's search domains are left alone. Existing installs keep their mode.
  Run `ray config set dns on` for short names.
- macOS: turning DNS on in the app selects `partial` rather than `on`.

### Fixed

- Windows: failed mesh route setup leaves the VPN on standby and reports an
  error instead of claiming it connected. Disconnect waits for DNS cleanup.
- Magic DNS answers valid IPv6 ping probes locally instead of trying to find
  a network peer for its resolver address.
- Windows: confirmation dialogs stay compact after closing a larger editor.
- SSH settings report unreadable configuration and controller-managed access
  instead of showing empty rules or claiming a managed grant was removed.
- Windows: configure a host firewall rule for mesh ICMPv6 echo requests.
- Windows: mesh SSH can be enabled through the app and CLI.
- Coordinators synchronize newer membership before renewing published network
  records, instead of republishing an unchanged stale roster.
- Saved networks survive older signed roster updates, and fresh joins retain
  their signed admission across reconnects. Pending joins retry after restart
  and appear in CLI status while awaiting approval.
- Windows: pending network joins show that coordinator approval is required instead
  of claiming the PC is connected before admission.
- Windows: Quit closes a hidden app window after the service finishes disconnecting.
- Windows: the service reads a pipe request before checking its caller, avoiding
  connection failures while preserving authorization checks.
- Windows: Disconnect keeps the service and saved memberships alive instead of
  terminating the Wintun session. Standby blocks VPN traffic in both directions.
- Windows: the app talks directly to the service over typed IPC, starts a stopped
  service, and shows connection errors without replacing saved networks with an
  empty list.
- Windows: joining closes the dialog immediately and shows a joining network
  card. Peer rows are compact, and saved networks stay visible while reconnecting.
- Windows: desktop and Start menu shortcuts launch the app directly without
  running Windows Installer repair checks.
- Windows: Disconnect and Quit interrupt a pending join or refresh instead of
  ignoring the action while the app is busy. Tray actions also work when the
  window is hidden.
- Relay and peer-discovery lookups keep HTTPS DNS fallback when plain DNS is blocked.
- After network changes, peer discovery retries DNS records that were missing
  before a peer started, instead of caching the earlier miss.
- Cached peer addresses expire after seven days, with up to eight paths per
  peer and 64 peers in both saved hints and the running lookup. Connected paths
  refresh hourly. Old hints without timestamps are discarded on upgrade.
  Cache write failures do not prevent startup or restore rejected addresses.
- Windows: `.ray` names resolve in `partial` DNS mode.
- With `dns off`, joining or leaving a network no longer routes `.ray` to
  Rayfish on Linux and Windows.
- Windows: joining or leaving a network while Rayfish is down no longer routes
  `.ray` to a resolver that is not running.
- Packets dropped for exceeding the TUN MTU are now counted and logged as warnings.
- `ray ping` records selected-path observations for each probe, reports path
  changes and reconnects, and stops labeling all replies with the final path.
  The display distinguishes observations from packet routes and reports unknown
  paths rather than guessing. Local failures and unanswered probes are no longer
  described as packet loss. Probes use the current connection and bound the
  send/reply exchange to one second.

### Security

- An exit node no longer forwards unsolicited inbound connections from the
  internet to the clients using it, and clients drop them too.

### Performance

- Windows: mesh route setup uses the native routing API instead of PowerShell.
- Windows: Connect combines adapter and route setup, preserves correct routes,
  and configures the ping firewall rule alongside route setup.

## [0.5.12] - 2026-10-28

### Changed

- Mesh SSH no longer limits the number of session channels on one connection.

### Fixed

- Completed SSH commands release their session state and forwarded agent sockets
  on reused connections.
- Status no longer counts denied join requests as waiting for approval.

## [0.5.11] - 2026-10-27

### Added

- Linux: `ray rootless` runs without administrator privileges, with private state,
  authenticated SOCKS5 and HTTP proxies (including HTTPS through CONNECT),
  TCP forwarding and explicit service exposure.
  Startup prints connection instructions. Commands automatically use your running
  rootless instance; `--system` selects the system daemon and `--rootless` selects
  your private instance explicitly.

- macOS connection logs include startup timings to help diagnose slow connections.
- iOS 18: a Rayfish control turns the VPN on and off from Control Center,
  the Lock Screen or the Action button.

### Changed

- The mesh protocol is now version 7, so that a device is told which pairing
  an unpair ends. Peers on versions 6 and 5 still connect.
- macOS: Install shell command shows a green confirmation when it succeeds and
  highlights the error when it fails.

### Fixed

- A peer whose old public address now reaches a different device (a home NAT
  that reassigned its port) no longer stays unreachable, even across restarts.
  The stale address is forgotten when the dial reaches the wrong device, and the
  peer is reached through the relay again within about a minute.
- Linux: IPv6-only hosts keep configured and system DNS servers for relay
  and discovery lookups, with IPv6 public fallbacks when needed.
- Denied network join requests stop retrying, including after restart, and show
  the coordinator denial in status. Invalid credentials and unavailable networks
  receive explicit replies.
- Rejected direct connections stop retrying. Refused and declined invitations
  report their outcome to the sender.
- Admin grants succeed only after the recipient confirms the key was saved.
- File offers acknowledge receipt, and declining a file tells its sender why the
  transfer stopped. File transfers require peers using file protocol version 3.

- SSH connections denied by the mesh firewall fail immediately instead of hanging.
- Mesh SSH: `ssh -A` exits when its command finishes, instead of hanging once
  the remote side has used the forwarded agent. A `-L` forward to a target that
  refuses the connection now reports "connect failed".
- TCP replies remain allowed after closing the write half of a connection.
  Tracking expires after both sides close, while resets remove it immediately.

- Linux rootless mode preserves GUI instance selection, reports SOCKS failures
  and adapts TCP traffic to smaller mesh paths. Network changes leave host DNS
  untouched, and private instances do not expose peer metrics.

- Direct connections keep retrying after approval if joining the network fails
  temporarily.
- illumos: remove stale tunnel interfaces after shutdown and before restarting
  after a crash.
- Unpairing no longer depends on the device and its primary being connected at
  that moment, which on-demand mode makes rare. A device that unpairs itself,
  such as a phone in the Android app, keeps asking its primary to revoke it,
  across restarts, until the primary confirms that the revocation is saved.
  `ray unpair <device>` keeps telling the device to delete its certificate until
  the device confirms, so a device that was offline gets the message later. An
  unpair interrupted by a restart is finished at the next start. A missed
  message used to leave the device's certificate unrevoked, or still on the
  device. A device paired again keeps the new pairing when a message about the
  earlier one arrives late. Pairing a device again now completes only once the
  primary's networks have stopped listing it as revoked, so that joining them
  right away does not undo the new pairing; if that takes longer than 10
  seconds, or one of those networks is not running, the pairing fails and can
  be tried again. A primary on an older release gets the earlier one-shot
  request.

### Security

- Mesh SSH: unix-socket forwarding (`ssh -L` and `-R` to a socket path) and
  agent forwarding now act as the login account instead of as root. Before, a
  peer allowed to log in as an ordinary account could reach root-only sockets
  and gain root on the host. Non-root accounts can no longer reverse-forward
  privileged ports, and sessions, forwards and connections are capped.
- Mesh SSH: a forward into this host's own SSH port (`ssh -J`, or `ssh -L`
  to it) is no longer taken for a local login by root. Before, any peer
  allowed an ordinary login could reach a root shell that way.

## [0.5.10] - 2026-10-19

### Added

- iOS: crash reporting, with an opt-out toggle and a Send diagnostics button in
  the You tab, as on Android.
- `just ios-run` builds, installs, and launches the iOS app on a connected iPhone.
- An iOS app, the counterpart of the Android one: networks, invites and QR
  codes, pairing, file transfer, firewall rules, join and connect requests,
  and identity backup and restore. It keeps the identity in iCloud Keychain on
  its own, so a new iPhone on the same Apple ID can restore it. It
  runs Rayfish as a VPN through a packet tunnel extension.
- `ray up --set KEY=VALUE` persists settings after startup, alongside controller
  enrollment. Repeat the flag for multiple settings; `--enable` is an alias and
  a bare key means `on`, for example `--enable v4-bridge --set dns=partial`.

- `ray connect deny`, `ray block`, `ray unblock` and `ray blocked` control who
  can send you connect requests; denying a request blocks its sender.
  `ray config set inbound anyone|known|none` refuses strangers or everyone.
  Refused peers get no reply, so they cannot tell a block from a full queue.

- `ray apply --invite-missing` privately invites aliases that have no joined
  device. The invitation waits in their `ray invitations` until they accept or
  decline; nothing joins on its own. Offline recipients get it when they come
  back, until it expires after 7 days. A recipient on an older Rayfish cannot
  receive one, so you get the code to send them instead. Accepting an invite
  that was revoked or has expired removes it.

- The macOS and Android apps show received invitations to join or decline,
  send an invite straight to someone's identity from a network you coordinate,
  block a connection request's sender, and set who can reach you and who is
  blocked. Android also shows your identity and can connect to a peer by it.
  On macOS a new invitation posts a notification you can join or decline from.

- `ray rename <network> <new-name>` renames a network on this machine only. Its
  hosts then resolve as `<host>.<new-name>.ray`, and its firewall rules, SSH
  access, exit-node settings and outstanding invites follow the new name. Other
  members keep their own name for it. A live network briefly reconnects under
  the new name.

### Changed

- Phones are outgoing-only while idle. After two minutes without traffic from
  the phone, Android and iOS close their peer links and disconnect from the
  relay, and reconnect as soon as the phone sends something. While idle, peers
  cannot reach the phone, file offers included, until it is used again.

- Android and iOS: a new install takes its mesh name from the device name in
  Settings, so `Alice's Pixel` joins as `alice-pixel`. iOS shares only
  `iPhone` until Apple grants the app the device name entitlement. A possessive `'s` is
  dropped from system hostnames everywhere, so `Alice's MacBook` becomes
  `alice-macbook` instead of `alice-s-macbook`.
- The `nightly` pre-release no longer includes the Android APK. Apps ship only
  with versioned releases; `ray update --nightly` still updates the CLI and
  daemon.
- Linux: the file-transfer and membership store moved from
  `/etc/rayfish/blobs` to `/var/lib/rayfish/blobs`. An existing store is moved
  on first start.
- Linux: mesh SSH commands, scp, rsync and root sessions start in their own
  systemd scope, so background jobs started from them survive a daemon
  restart. Open SSH sessions still disconnect.
- The systemd, OpenRC and SysV services now restore DNS and exit-node settings
  when the daemon stops or crashes. The daemon raises its own open file limit
  and never lowers one the host set higher.
- On systemd-resolved, Rayfish is chosen only when `/etc/resolv.conf` points at
  the resolved stub and resolved is running; otherwise it writes resolv.conf.
- `ray connect` takes the peer's identity, shown by `ray status` and
  `ray identityof`. Contact ids and `ray contact` are removed. A node on 0.5.9
  cannot `ray connect` to a newer one until it upgrades.

### Fixed

- Android: error messages say what went wrong instead of showing `v1=...` or
  nothing.
- After pairing, a new device joins all of its networks at once instead of
  waiting for each join to finish before starting the next. The device it
  paired with now admits those joins side by side too, so pairing with many
  shared networks takes about as long as joining one.
- Someone who joins a network seconds after it was created is no longer
  dropped from it right away. A background check could mistake the new network
  for one that failed to start and start it a second time, and the second copy
  then published the roster from before the join.
- Android: receiving or sending a file no longer crashes the app when Android
  15 or later has used up the daily background transfer time; the transfer is
  marked failed instead.
- Android: crash reports for killed processes are grouped by exit reason and
  signal, and connection errors keep the underlying system error.
- On systemd-resolved hosts, Rayfish no longer receives DNS queries for every
  name on the machine; only `.ray` is routed to it.
- After a crash, Rayfish no longer restores an old resolv.conf over one that
  NetworkManager or DHCP rewrote in the meantime. resolv.conf is written
  atomically, a symlinked resolv.conf is restored as a symlink, IPv6 DNS
  servers are kept, and an unwritable resolv.conf gives a clear warning.
- Turning DNS on while Rayfish is already up no longer leaves an old watcher
  fighting the new settings.
- DNS-over-TCP queries to Rayfish now fail at once instead of hanging.
- An IPv6 exit node no longer loses its router-advertised default route when
  forwarding is turned on, and turning it off restores each interface's own
  forwarding setting.
- An exit node now forwards traffic on hosts whose firewall drops forwarding
  (Docker, ufw, firewalld), or prints the command to allow it.
- Using an exit node on Linux no longer overwrites packet marks set by
  WireGuard, Mullvad or kube-proxy, and container traffic is no longer routed
  around the tunnel.
- Exit-node rules removed by a firewall reload or `nft flush ruleset` are
  restored within 30 seconds, and so is the mesh SSH firewall accept. TCP MSS
  is clamped on exit traffic.
- The mesh SSH firewall check now sees a native nftables drop on hosts that use
  iptables-nft.
- Linux: if the TUN device fails, the daemon exits and the service manager
  restarts it, instead of reporting the VPN as up while carrying no traffic
  (systemd, OpenRC and launchd restart it; SysV does not).
- Linux: taking the Rayfish link down from outside no longer leaves the mesh
  dead until the next `ray up`.
- Linux: `ray up` works on hosts that disable IPv6 for new interfaces, and the
  error for a missing `/dev/net/tun`, missing CAP_NET_ADMIN or disabled IPv6
  says which it is.
- UDP packets larger than the MTU are no longer dropped: IPv6 fragments pass
  the firewall when their first fragment does.
- `ray up` warns when another interface, such as Yggdrasil, routes part of
  `200::/7`.
- Router solicitations and MLD reports no longer show as dropped packets.
- Linux: the connection recovers right after the machine wakes from sleep.
- Starting two daemons at once now fails cleanly instead of breaking the
  running one.

### Security

- Self-update no longer stages the new binary under a fixed name in the shared
  temp directory.
- Config files holding secrets are private from the moment they are created.
- Services reached through the IPv4 bridge see the host's own address instead
  of `127.0.0.1`, so mesh peers no longer get trust meant for local clients.
  Services that trust the host's own subnet now treat bridged peers as LAN
  clients. On hosts with no IPv4 address besides loopback, the bridge now
  serves nothing.
- The local control socket limits concurrent and stalled clients.

### Performance

- An idle iPhone no longer wakes several times a minute. It used to rebind its
  connections on every wake, and the relay and open peer links kept waking it.

- Linux: the TUN MTU is now 1280, so full-sized packets fit one QUIC datagram
  instead of being split in two.

## [0.5.9] - 2026-10-15

### Added

- `ray firewall test <peer> <proto:port>` shows whether the firewall would let a
  packet through and which rule or default decides, without sending anything.
  `--direction out` checks traffic to the peer, `--network` looks the peer up on
  one network, and `--json` prints the verdict for scripts.

### Changed

- Updated peer connections to iroh 1.3 with upstream connection setup and
  protocol routing fixes.

- Standalone forwarding uses a 16 KiB QUIC send queue instead of 1 MiB so
  excess traffic is dropped sooner rather than building a long backlog.

- mDNS discovery listens in 30-second windows instead of keeping its sockets
  open. Windows start on the clock every 5 minutes (:00, :05, ...) on
  every platform, so nodes listen at the same time, and right away
  after joining another network. On busy Wi-Fi the open sockets received every mDNS
  packet on the LAN, which drained Android batteries. LAN sightings now expire
  after two missed windows.

### Fixed

- `.ray` names resolve on hosts with systemd-resolved `DNSOverTLS=yes`. Rayfish
  now turns DNS over TLS off on its own interface, since Magic DNS answers plain
  UDP only; lookups used to time out.

- `ray apply` accepts target exclusions containing aliases with no joined
  devices. Rules go only to concrete targets, so later user devices receive no
  grant before reapplying. Peer exclusions still require joined devices.

- The macOS Files page asks before replacing an existing file, shows live
  download progress, and offers Show in Finder for received files.

- The macOS app reuses its VPN session for status updates and commands, avoiding
  memory growth while it stays open.

- Mesh SSH port mapping, TCP resets and Magic DNS replies now find the
  TCP or UDP header after IPv6 extension headers instead of assuming it
  starts at byte 40, which wrote the new port into the extension header.

- Mesh SSH reports a child killed by USR2, TSTP, CONT or WINCH by its signal
  name instead of a bare number the client could not read.

- `ray files` shows transfer progress and state instead of only the
  total size and file name.

- A fresh install without `settings.toml` now starts with on-demand mode and
  the macOS pf passthrough on, as documented. A pending-join update no longer
  races with other settings writes and loses one of them.

- Leaving a network could close a peer connection that a concurrent reconnect
  had just reused for another network.

- Turning mDNS discovery off while a window was opening could leave the mDNS
  sockets open and still answering lookups.

- Failed file downloads stay in `ray files` for retry with `ray files accept <id>`,
  reusing data already downloaded. Android offers Retry on Home and in notifications.

- SSH to your own mesh address permits your local account without a password.
  Root may select any account; mesh SSH grants do not apply to local callers.

- `ray leave` reaches the network's coordinator even when the connection to it
  had gone idle, as it usually has on a phone. The device no longer stays on the
  roster holding its hostname until someone runs `ray kick`.

- Creating or joining a network no longer overwrites a saved network of the same
  name that is not active, such as one still waiting for its restore, along with
  its keys. A `--name` that another network holds is refused, and a name Rayfish
  picks itself gets the next free suffix, so a second `gaming` joins as
  `gaming-1`.

- Transfers over a link that loses packets no longer stall for seconds at a
  time. Packets too large for one QUIC datagram travel in pieces, and the
  receiver keeps up to 64 unfinished ones per peer, each for up to 5 seconds.
  When lost pieces filled those slots, every later split packet was dropped
  until they expired. Now the oldest unfinished packet makes room.

- On Linux, outgoing mesh traffic could stop until Rayfish was restarted, while
  `ray status` still showed peers as connected, after the TUN interface handed
  over a large offloaded packet that Rayfish could not split ("too many GSO
  segments"). Rayfish now drops that one packet, counts it as a `TunRead` drop,
  and keeps forwarding.

- The Linux systemd service starts the daemon as root again so it can
  configure the interface and manage DNS.

## [0.5.8] - 2026-10-04

### Added

- Experimental `ray config set quic-engine fq-codel` gives inner flows
  separate queues and favors sparse traffic over bulk transfers. It combines
  CoDel queue management with loss-tolerant congestion control and applies after restarting the daemon.

- `ray files auto-accept add/remove <peer>` saves trusted file senders; `list`
  shows their identities. The macOS Files page can add and remove them too.

### Changed

- `quic-engine` replaces `quic-congestion`, with `standalone` (default) and
  `fq-codel` choices. Both use loss-tolerant congestion control. Saved controller
  settings migrate to the corresponding engine. macOS Settings and Android You
  offer an engine selector and a reconnect or restart action.

### Fixed

- Peer send queue metrics include the FQ-CoDel backlog and use the selected
  engine's QUIC buffer size.

- Network-scoped firewall rules apply to peers sharing that network, regardless
  of which shared network carries their packets.

## [0.5.7] - 2026-10-03

### Added

- `ray status` and the macOS app warn when a peer connection has high latency,
  packet loss, or a backed-up send queue.

- `ray identityof <contact-id>` looks up the advertised device identity without
  connecting to the peer or requesting approval.

- Android can send files from Home and network details. Home shows incoming and
  outgoing transfer progress and recent results separately from access requests.

- `ray ssh on|off` enables or disables mesh SSH and saves the setting. The
  `ray ssh` command also manages SSH grants and shows server state.
- Mesh SSH can use a different port with `ray config set ssh-port <port>`, so
  another SSH service can use mesh port 22.
- Experimental: `ray config set quic-congestion loss-tolerant` switches the
  tunnel to a congestion controller that ignores ordinary packet loss. It
  applies on restart; the default stays `cubic`. The macOS app has a toggle
  for it in Settings, and tab completion offers both values.

### Changed

- Android shows device names instead of IPv6 addresses, uses larger text, and
  distinguishes VPN connectivity from file-only standby on Home.

- Android keeps its file relay reachable while idle so peers can deliver file
  offers, while mesh links still close until the phone sends traffic.

### Fixed

- New members and reconnecting peers no longer get stuck with a connection
  that appears online but cannot carry traffic.
- The macOS app version now matches the Rayfish version in `Cargo.toml`.
- IPv4 listener bridging is enabled by default on fresh installs and starts
  with the macOS app's VPN. An explicit `v4-bridge off` setting is preserved.
- The macOS app bridges IPv4 services through its background helper so macOS
  can deliver mesh connections to them, including when mesh SSH is disabled.
- Android firewall forms keep the selected peer after activity recreation.
- Android shows file transfer cancellation only for outgoing transfers.
- Coordinators that leave with `ray nuke --force` publish their departure so
  offline coordinators do not restore a stale roster. Valid destruction notices
  are accepted even when the local roster is stale.

- Bash completion installed by the macOS app now registers in new terminals.
- Clicking a peer in the Android, macOS, or web UI copies its full `.ray` domain.
- Incoming pings no longer keep Android's mesh transport awake or wake it after
  idle suspension.
- `ray status` groups paired devices under their primary even while they are offline.
- Installing the macOS app's shell command also enables tab completion in new terminals.
- Android restores the active mesh notification if it is swiped away while the
  mesh service is still running.
- macOS shows auto-accepted file transfers and their progress in the Files page
  and notifications. Clicking a completed notification reveals the file in Finder.
- `ray apply` treats concrete hosts in the spec as the desired network
  membership, joining missing managed machines and removing machines no longer
  named. Firewall wildcards no longer preserve undeclared members.
- `ray apply` retries joining an online managed machine when the coordinator's
  roster lists it but the machine does not have that network active.
- `ray apply` kicks removed hosts from closed networks even after their managed
  machine record is gone, and reports failed removals as errors.

- Android network sheets remain scrollable with the keyboard open or in landscape.
- Android keeps the last known status when a refresh fails and offers Retry.
  Foreground updates now share one reader across tabs and activity recreation.

- Android downloads started from Home continue when switching tabs. Navigation
  and text inputs survive activity recreation, and Back closes network details.

### Performance

- Linux enables TUN TCP/UDP segmentation and receive offloads, batching packets
  between the mesh and kernel to reduce per-packet work.
- macOS batches packet-tunnel I/O. Peer traffic uses a bounded QUIC datagram
  queue without adding another per-peer queue in the forwarding path.
- Peer metrics report QUIC queue depth, congestion window, loss,
  path MTU, and TUN offload and batching state for throughput diagnostics.

## [0.5.6] - 2026-10-01

### Added

- The macOS Settings page shows the app version and lets you turn automatic
  updates on or off.
- When a macOS update is ready, a notification offers to restart Rayfish and
  install it. The VPN reconnects if it was connected before the restart.

### Fixed

- Mesh SSH reuses the system OpenSSH ED25519 host key when `sshd -T` cannot
  inspect the server configuration, instead of presenting a generated key.

- The macOS app reports version 0.5.5 instead of the stale 0.4.2 value.

- Peers reconnect after a dial stalls during a network outage instead of
  remaining unreachable until Rayfish restarts.

- macOS release builds sign Sparkle's update helpers so Apple accepts the app
  for notarization.

- `ray status` highlights a peer's RTT only when it exceeds that peer's recent
  baseline, so normal long-distance connections stay neutral.

## [0.5.5] - 2026-09-29

### Added

- Paired devices pick up networks added to their primary while they were offline.
  New networks are joined when the device reconnects.

- `ray apply` accepts `*-host-a,host-b` as a target, including aliases and
  groups, to skip firewall suggestions and SSH grants on those devices without
  removing them from the network. Targets expand at apply time; reapply after
  new hosts join.

- `ray fw` is an alias for `ray firewall`.

- The macOS app checks for stable updates and installs them when it quits. Use
  "Check for Updates" in the app menu to check at any time.

### Changed

- Selecting an exit node captures both IP families and DNS. Unsupported families
  and unavailable exits stay blocked until the exit is cleared. Transport traffic
  remains outside the tunnel. Android exit routing is deferred.

- `ray status` shows each network's admission mode. Member networks show
  `mode unknown` because the coordinator does not share this setting.

- `ray firewall show` displays peer hostnames when known, falling back to short
  identities for unresolved peers. JSON output keeps identities.

- `ray identityof <peer>` searches all networks. If the name has different
  identities, it lists the network, name, and full identity in a table.
  The existing `ray identityof <network> <host>` form still works.

### Fixed

- The macOS app retries its VPN connection when the network becomes available
  after an offline login. Disconnecting in the app still keeps it offline.

- `ray apply` skips the local machine when applying SSH grants, avoiding a
  misleading controlled-machine warning and failed exit status.

- Local macOS release builds no longer fail while copying Sparkle.

- Enabling mesh SSH automatically allows its internal TCP listener on the mesh
  interface when blocked, using active UFW or falling back to ip6tables when no
  firewall manager is active. Startup also checks the rule.

- Android release and nightly APKs use a permanent signing key so future updates
  preserve app data. Existing debug installs need a one-time backup and restore
  into the release app, which installs alongside the debug app.

- `ray nuke --force` leaves the network running when another coordinator remains.
  The last coordinator tells all peers to leave before closing connections, with
  signed deletion records for peers that missed the notice.

## [0.5.4] - 2026-09-29

### Added

- macOS developers can build an optimized, locally signed app with
  `just macos-release` and install it with `just macos-release-install`.

- `ray apply` accepts per-host `ssh` grants. Applying them to controlled
  machines enables mesh SSH and permits the named peers to log in as the listed
  local accounts. Removing a grant from the spec removes that managed grant.

- Pending-join queue evictions are now exposed through the
  `pending_joins_evicted` metric, making approval-queue saturation observable.

- Firewall suggestions accept `*-host-a,host-b` in `allows` to allow every
  network peer except the named hosts, including peers that join later. Paired
  devices sharing a user identity are excluded together. `ray apply` also accepts
  groups and aliases in exclusions and expands them to joined hostnames.

- `ray dns partial` resolves explicit `.ray` names without adding search domains
  for bare peer names. `ray config set dns partial` selects the same mode.

- `ray up --enable-ssh` enables and saves mesh SSH while bringing the node up.
  Peer and Unix-user access still follows the existing SSH allow rules.

### Changed

- `ray status` hides IP addresses in text output unless `--with-ips` (or `--ips`)
  is given. JSON output keeps its address fields.

- Mesh SSH no longer prints an authorization banner on successful connections.

- `ray status` shows managed machines only with `--machines`.

### Fixed

- Unpairing a device keeps networks it joined independently, including networks
  it coordinates, and removes only memberships gained through its pairing
  certificate.

- Pairing joins all shared networks when several joins reach the same coordinator
  at once. Concurrent joins reuse one mesh connection to that peer.

- Managed machines can join another network while already connected to its
  coordinator through a different network.

- mDNS discovery can be turned on or off without interrupting the VPN or existing peer connections.

### Security

- Network invite secrets are no longer written to debug logs during joins.

## [0.5.3] - 2026-09-28

### Added

- macOS Settings and the Windows dashboard can view and edit Rayfish firewall
  rules, including peer and network selection and the inbound default action.

### Fixed

- The macOS app serves mesh SSH through a separate helper so macOS no longer
  drops connections to a listener inside the VPN extension. Enable Rayfish's
  background helper in Login Items & Extensions when prompted.

- `ray logs` includes macOS app, tunnel, and Rust core diagnostics, with
  `--since` and `--follow`. The app's bundled CLI can read logs while disconnected.

- Starting a second daemon now fails before it creates another TUN interface or
  changes routes and DNS, leaving the running VPN and its IPC socket intact.

- The macOS direct tunnel starts correctly when connecting from the app.

### Performance

- **macOS packet forwarding now uses the system tunnel directly.** Packets no
  longer cross the Swift bridge or a Rust channel, and TUN reads no longer need
  an intermediate copy.

## [0.5.2] - 2026-09-25

### Added

- Intel Macs can use the standalone CLI and daemon, self-update, install script,
  and signed native app DMG again.

- macOS notifies you about connection requests, network join requests, and incoming
  files. Click a notification to review it; files can be saved or declined in the app.

- macOS Settings can enable mesh SSH and manage which network peers may sign in
  and which local accounts they may use.

### Fixed

- Mesh SSH honors a peer's grants across all verified shared networks, even when
  its current connection was established through a different network.

- The macOS app's bundled CLI authorizes the app's user without an operator
  setting. Connection approvals and firewall changes work from that user's shell.
  The standalone daemon keeps its operator access rules.

- Pending network joins reach every available coordinator, so any coordinator
  can approve them. Approval clears the request from the other coordinators.

## [0.5.1] - 2026-09-25

### Added

- **Windows has a desktop dashboard and tray app matching the macOS design.**
  Closing its window leaves Rayfish in the notification area, where the VPN can
  be connected, disconnected, reopened, or disconnected and quit.

- **Windows and macOS can start Rayfish at login.** Enable it from Settings to
  open the desktop app after signing in. The macOS app also connects the VPN.

- **Managed machines restore missing controller inventory entries automatically.**
  New enrollments keep a signed receipt and announce themselves at startup and
  reconnect, with retries every five minutes. `ray machines confirm <endpoint-id>`
  enables recovery for an existing machine that already trusts this controller.
  Explicitly forgotten machines stay forgotten until confirmed or enrolled again.

### Changed

- **The project README is now a short overview and install guide.** It links
  directly to the macOS DMG, Windows installer, and full Rayfish documentation.

- **Windows nightlies now contain only the CLI and daemon.** The Windows
  desktop installer and macOS DMG are produced for stable releases only.

- **Machine management continues to support protocol v1.** Enrollment, status,
  and delegated network changes work with older peers. Signed receipts and
  inventory recovery require both endpoints to support v2.

### Fixed

- **Mesh connections recover when a replacement connection fails to arrive.**
  Rayfish retries the missing link automatically, so SSH and other traffic do
  not have to wait for another recovery trigger.

- **Kicks now revoke the removed device across the mesh.** Remaining peers drop
  its network route and close its last shared connection, while the kicked device
  removes the network from its local status and open desktop dashboard. A fresh
  invite or approval can admit the same device again immediately.

- **Commands that target network members accept their hostnames consistently.**
  Admin grants now accept names, and network-scoped commands do not resolve a
  duplicate name from another network.

## [0.5.0] - 2026-09-24

### Added

- **The macOS Devices page shows machines you control,** including their status
  and networks, and supports direct peer connection requests and approvals.

- **macOS Settings includes Magic DNS and mDNS discovery toggles.** DNS changes
  apply immediately; mDNS changes briefly reconnect the VPN.

- **Production macOS app builds run in GitHub Actions.** Versioned releases
  produce signed, notarized Apple Silicon disk images, with manual builds
  available as workflow artifacts. The installer has a Retina-ready Rayfish
  design with drag-to-Applications installation.

- **The macOS app bundles the original Rust `ray` CLI.** It uses the same
  commands and output as the standalone binary and talks directly to the
  running tunnel over Rayfish's normal local socket. Use the app to connect,
  disconnect, and quit the NetworkExtension session.

- **macOS has a compact native menu bar menu alongside its full window.** Connect or
  disconnect, see networks, and copy device addresses without opening the dashboard.

- **macOS imports an existing Rayfish service automatically on first launch.**
  The app detects the service's state directory, stops and disables the old
  service, and copies its identity and saved networks before connecting.
  The original state is kept, and a failed import restores the service.

- **Controllers can enroll and manage machines directly.** A machine runs
  `ray up --controller <ticket>` once, then its controller can inspect it and
  delegate network joins and leaves. Enrollment tickets may be one-time or
  reusable and can be revoked without affecting machines already enrolled.
  `ray apply` reconciles their network membership from the live per-network
  diff, using endpoint identity when a machine has a network-specific hostname.

### Changed

- **macOS Settings aligns the DNS and mDNS switches to the right of each row.**

- **macOS releases support Apple Silicon (arm64) only.** Both the native app DMG
  and the standalone CLI with daemon support remain available. Intel macOS builds
  are no longer published.

- **The CLI bundled with the macOS app omits `ray gui` and `ray set-operator`.**
  Standalone CLI builds retain both commands, including on macOS.

- **The macOS menu bar has a connection switch.** The header shows Rayfish and
  its current status, with an on/off switch to connect or disconnect.

- **macOS copies peers' full domain names,** such as `remote-device.testnet.ray`,
  from the menu bar and device context menus.

- **Quitting the macOS app disconnects its VPN before exiting.** Closing only
  the main window leaves the menu bar app running.

- **macOS records startup, connection changes, and failures in Console** under
  the `com.rayfish.app` subsystem.

- **macOS matches the website and web dashboard's colors, fonts, and compact
  network cards, with the Rayfish logo for its app and menu-bar icons.**

### Fixed

- **The macOS tray stays open when toggling the VPN connection,** so connection
  progress and updated status remain visible.

- **The macOS shell command works when the app's path contains spaces or
  apostrophes.** Installing it again preserves the rest of the shell configuration.

- **macOS migration reports failures to restore a disabled legacy service,**
  instead of silently leaving its launchd override enabled.

- **Failed macOS tunnel startup shuts down the Rust node,** releasing its
  sockets and state files before another connection attempt.

- **The macOS UI can reach the tunnel after extension upgrades** without relying
  on a separately registered command service. The app uses macOS provider messaging.

- **Opening the macOS dashboard brings it to the current desktop,** instead of
  switching back to the desktop where it was last shown. Open Rayfish uses
  Cmd+O in both the tray and app menus.

- **The macOS tray updates while open,** including connection activity, errors,
  networks, and peer status. Closing the dashboard hides it to the tray without
  quitting or disconnecting the VPN.

- **macOS disconnect no longer panics while stopping the Rust node.** Network
  connections, protocol cleanup, and CLI shutdown run concurrently, and system
  logs record how long disconnect takes.

- **macOS displays IP addresses as plain text with copy actions,** avoiding
  inverted glyphs in selectable address text on newer macOS versions.

- **macOS waits for a new VPN connection to start before reporting failure,**
  avoiding a stale disconnect error immediately after clicking Connect.

- **macOS updates an older running tunnel extension when the app starts,**
  instead of showing missing networks or timeouts after replacing the app.

- **macOS no longer flashes "connecting" during status refreshes.** Both views
  show the VPN's connection state, and updates continue when the main window closes.

- **The macOS UI and CLI can talk to the tunnel at the same time.**
  Separate authenticated connections prevent intermittent "tunnel did not
  respond" errors while the app is open.

- **macOS keeps packet forwarding active after its VPN connects.** The app now
  uses the interface and DNS settings supplied by macOS instead of trying to
  configure a separate daemon interface and silently returning to standby.

- **macOS tunnel startup uses a valid IP address in its network settings,**
  fixing the "Invalid NETunnelNetworkSettings tunnelRemoteAddress" error.

- **macOS shows when the network extension needs approval in System Settings,**
  instead of displaying an import spinner while waiting for permission.

- **macOS development builds use Apple Development signing and matching
  provisioning profiles for local testing without release notarization.**

- **macOS correctly registers and keeps its tunnel system extension running.**
  The bundled extension's filename now matches its identifier, fixing
  "Extension not found in App bundle" when connecting.
  Its package type also identifies it as a system extension so macOS recognizes
  the tunnel category.

- **macOS opens its main window on launch and from the menu bar or Dock.**

- **macOS builds use the app's current entitlements file and valid system-extension
  signing entitlements.**
  Release builds enable hardened runtime and omit debugging entitlements for
  Developer ID notarization.

- **macOS app and CLI use the tunnel identifier and shared storage group from
  the provisioning profiles.**

- **Magic DNS activates on hosts whose resolver ignores root-zone queries.**
  Some consumer-router forwarders answer dotted names but stay silent for
  `. NS` probes, which the takeover treated as a dead upstream and refused to
  run, leaving `.ray` names unresolvable on the host. A silent root probe is
  now followed by a plain `example.com A` question before the upstream is
  given up on.

- **Fresh installs enable Magic DNS by default.** The DNS toggle previously
  started off until it was enabled explicitly.

- **Delegated joins accept the public network key printed by `ray status`.**
  A controller can now identify its active network by local name or public key.

- **Mesh SSH sessions no longer drop on the second command when the client asks
  for compression.** `Compression yes` in `ssh_config` selected a zlib path that
  fails to decompress the second message a client sends, so a session opened,
  printed the motd, ran one command, and then died with only "closed by remote
  host" to show for it. The mesh SSH server offers no compression at all now.

- **Linux config saves no longer crash the daemon on musl.** User and group
  lookups now use caller-owned buffers, so concurrent saves cannot corrupt
  process memory.

- **Network changes no longer leave control ping working while ordinary mesh
  traffic disappears.** A delayed handshake from a replaced peer connection
  could put its stale route back into the forwarding table. The live connection
  now closes the replaced connection and remains current, including its
  network-handle and idle-capability state.

## [0.4.2] - 2026-09-19

### Added

- **Android: an opt-in periodic diagnostics report.** Off by default, under
  Periodic diagnostics in You, and only available while crash reporting is on.
  With it on, the app sends one diagnostics report every eight hours, but only
  when the window has something in it: new warnings or errors from the core, or
  an unusual number of network-callback rebinds. Quiet windows send nothing and
  carry their counts into the next one. Reports go out only while Rayfish is
  running, with a tunnel or in standby, and stop entirely when it is off. This
  exists for the faults that only show up overnight, where by morning the
  evidence has already been evicted from the log ring.

### Changed

- **Android updates background file notifications when file state changes.**
  Idle standby no longer checks for offers and transfers every four seconds.
  Auto-accept, progress, save completion, and pending-save timeouts still work.

- **LAN discovery uses a 30-second base interval and ignores unchanged
  announcements.** This reduces background multicast traffic and repeated logs.
  New LAN peers can take 30 seconds or more to appear, and LAN address lookups
  wait longer for the next query. Update LAN peers together for consistent
  expiry behavior with the slower announcements.

- **Routine TUN packet logs require trace logging.** Normal debug diagnostics
  retain connection and failure details without formatting a log for every packet.

- **Tunnel MTU increased from 1280 to 1500 bytes on desktop and Android.**
  Desktop devices that reject 1500 fall back to 1280. Peers exchange their
  receive limits so larger packets get valid ICMP feedback instead of being
  injected into a smaller TUN. Mesh fragmentation carries packets over smaller
  QUIC paths.

- **Mesh protocol 6 supports protocol 5 peers during rollout.** New peers use
  fragmentation with each other and send only whole datagrams to protocol 5
  peers. Coordinators advertise protocol 5 in signed network records so older
  peers can still join. Paths that need fragmentation still require both peers
  to run protocol 6.

- **Linux: the mesh interface is now named `rayfish0` instead of `tun0`.** The
  kernel's default name says nothing about which program owns the device, and
  on a host running more than one tunnel it went to whoever started first. The
  index still comes from the kernel, so a second device becomes `rayfish1`.
  Firewall rules, monitoring or scripts that match on `tun0` by name need
  updating; nothing inside Rayfish assumed the name. macOS keeps `utunN` and
  FreeBSD keeps `tunN`, neither of which accepts an arbitrary name; Windows
  already named its adapter `rayfish`.

### Fixed

- **Magic DNS configures itself on FreeBSD.** Rayfish enables `local_unbound`
  and registers `.ray` as a private `resolvconf` domain instead of retrying an
  unsupported desktop backend every minute.
- **Android retries file notifications after transient failures.** Background
  retries preserve the Downloads result and stop once reconciliation succeeds.

- **Android stops retrying desktop DNS configuration every minute.** VPN DNS
  continues to be managed by Android, without the unsuccessful background retry.

- **Android ignores bandwidth and signal-strength updates that do not change
  connectivity.** These could trigger network refreshes and background lookups
  every few seconds. Real Wi-Fi/cellular handovers and address, route, DNS and
  reachability changes still refresh the connection, including behind the VPN.

- **Restoring a paired device also restores its networks.** New identity backups
  include the pairing certificate and saved networks. Restoring one brings the
  networks back automatically and retries connections as they become available.
  Existing key-only backups remain readable but still need a new pairing.

- **Idle mesh SSH sessions stay connected while the client is responsive.**
  The server sends SSH keepalives after 15 seconds without incoming traffic,
  keeping firewall flow tracking alive, and closes the connection after roughly
  a minute without a response. Responsive sessions no longer have an idle cutoff.

- **SSH and transfers no longer stall when a QUIC path cannot carry a full
  IPv6 packet.** Rayfish now splits oversized packets into tunnel fragments and
  reassembles them before firewall checks and delivery. Previously it dropped
  those packets and sent an MTU reduction below IPv6's 1280-byte minimum, which
  hosts must ignore. Reassembly has per-connection and daemon-wide memory limits
  and expires incomplete packets after five seconds.

- **A resolver on loopback no longer forms an unbounded DNS loop.** Pointing
  another VPN's custom-DNS setting at Rayfish is what makes `.ray` names resolve
  while its tunnel is up, but that VPN runs its own resolver on a loopback
  address and makes it the host's only nameserver, so Rayfish forwards there and
  the two send the machine's whole DNS back and forth. Loopback upstreams are
  now rate-limited by the same guard that already covered another mesh's
  resolver, rather than dropped: on a host where the capture found nothing else,
  dropping it would leave off-mesh names with nowhere to go at all.

- **macOS: the DNS forwarder follows the host's resolvers instead of the set it
  found at startup.** Every name outside `.ray` is forwarded to the system
  resolvers captured when Rayfish took over DNS, and that capture never moved
  again: joining another network left the old router in the list, and another
  VPN connecting or disconnecting replaced the machine's resolvers without
  replacing ours. Starting the daemon while such a VPN was connected was the
  worst version, since the captured set was that VPN's own resolvers and they
  stopped answering the moment it went away, taking every off-mesh name with
  them until the next restart. The set is now re-checked every fifteen seconds
  by asking each candidate whether it actually answers, which is also what
  sorts a dead entry out of the front of the list, where it used to cost every
  lookup a full timeout. A pass that finds nothing alive changes nothing.

- **Windows: the installer no longer fails verification on every download.**
  It fetched the published checksum and compared the first field, but
  PowerShell 7 hands back the response as a byte array rather than text, so the
  first field was the decimal value of the digest's first character. Every
  install aborted with a mismatch reporting a two-digit expected checksum. The
  installer now decodes the response before parsing it.

- **macOS: connecting Mullvad no longer takes the whole machine's DNS down.**
  Rayfish published its resolver as a network service but never named the
  interface that service runs on, in the `Setup:` half of the system
  configuration store. Mullvad reads exactly that key before it will read a
  service's DNS, and treats its absence as "this service has no DNS", which
  nothing it writes can ever satisfy: it rewrote every service's resolver, its
  own and the physical link's included, a few times a second for as long as it
  stayed connected, so name resolution never settled and nothing resolved at
  all. The same read is what it puts back on disconnect, so it also removed
  Rayfish's resolver on the way out instead of restoring it, which is why `.ray`
  went quiet when that VPN was switched off. Rayfish now publishes the key. Note
  what this does not change: while Mullvad is connected it owns DNS for every
  service by design, so `.ray` names still do not resolve until it disconnects.

- **A failed `ray join` says why.** It reported only that no peer would serve
  the roster, and the daemon log reduced the reason to "failed to connect to
  peer", so a report of a failed join carried nothing to act on. Both now carry
  the underlying error.

- **Windows: a coordinator no longer republishes its network record every five
  seconds.** Saving a network's config re-checks that the file is on disk, and
  Windows rejects that check on a file opened for reading, so it failed every
  time. The coordinator read the failure as "the roster is not durable yet" and
  retried, at thirty times the intended rate, for as long as the daemon ran,
  once per network. The retries also filled the diagnostics log with a warning
  every five seconds, crowding out whatever a report was collected to show.

- **macOS: the mesh survives another VPN's kill switch.** Connecting Mullvad
  took the mesh down on the spot, and it stayed down for as long as that VPN was
  connected: pings to a peer got no reply, while the daemon, its routes and its
  transport were all healthy. The traffic such a firewall permits is enumerated
  (its own tunnel and resolvers, and with local network sharing on, the private
  IPv4 ranges plus `fc00::/7`), and it blocks everything else, so the overlay's
  `200::/7` matched nothing and was dropped before it ever reached Rayfish.
  Another mesh VPN on the same host is unaffected only because its addresses
  happen to fall inside `fc00::/7`. Rayfish now loads a rule of its own that
  passes traffic on the mesh interface, evaluated ahead of that VPN's rules.
  Nothing leaves the host in the clear: the rule matches the mesh interface
  alone, and what the daemon sends on is still routed by the table the other VPN
  owns. `ray config set pf-passthrough off` turns it off, and `ray up` then
  reports which ruleset is swallowing the traffic instead of leaving you to find
  out.

- **Android: disabling and re-enabling Rayfish no longer strands a DNS retry
  loop each time.** The loop that keeps trying to hand system DNS over to the
  mesh is stopped by going on standby, but not by going fully offline, and it
  survives in the app's process because the node is rebuilt around it. Android
  never accepts that handover, so the loop can never finish on its own: every
  "go fully offline" cycle left another one behind, waking the device once a
  minute for the rest of the app's life and filling the diagnostics log with its
  own retries. One device had three, between them crowding out most of what the
  log was there to capture.

- **Android diagnostics now include the app's own log, not just the core's.**
  Everything that decides whether the tunnel comes up at all happens on the
  Android side, so a report sent because Rayfish would not come back on used to
  arrive showing a healthy core and no sign of the attempt that failed.

- **A peer no longer advertises addresses of an IP family its VPN has taken
  away.** With Mullvad connected and IPv6 disabled in its tunnel, the host keeps
  its IPv6 addresses while the route behind them is gone, so every IPv6 send
  fails with "no route to host". Those addresses were still published as ways to
  reach the node, and peers kept dialling them: each attempt opened a path that
  could not be answered, closed it, and the two ends churned for as long as the
  VPN stayed up, falling back to a relay in between. Candidates are now checked
  against the routing table before they are published. Only globally routable
  ones are checked, so a LAN address on a network with no IPv6 from its ISP still
  gets advertised and on-link peers still connect directly.

- **Linux: the VPN interface is brought up and down through the kernel, with no
  `ip` binary needed.** Bringing the link up and down was the one step that
  shelled out to `iproute2` while the address and the route next to it went
  straight to the kernel. On a host whose service `PATH` has no `ip` (NixOS
  packaging, minimal containers) that single step failed and everything around it
  succeeded, so the daemon activated onto an interface that was never brought up:
  `ray ping` answered normally, because it does not use the tunnel, while every
  real packet vanished. Standby had the mirror image of the problem, leaving the
  interface up and the `200::/7` route installed with nothing behind it, so
  traffic to that node black-holed instead of failing fast.
- **`ray up` fails out loud when the interface cannot be brought up.** It used to
  report the VPN as up, with the failure noted among any warnings, and go on to
  log "data plane activated". Now the node stays on standby and says why, so
  `ray status` is not left claiming a data plane that cannot carry a packet.
  Problems that do not stop activation are written to the log as well as returned,
  since a daemon activating at service start has nobody reading its reply, and
  failures that happen while configuring the interface now record what the system
  actually said instead of only the step that failed.

- **macOS: `.ray` names keep resolving after another VPN comes and goes.**
  Mullvad (and anything else that takes DNS the same way) writes its own
  resolver over every network service in the system's dynamic store while it is
  connected, ours included, and deletes those entries on disconnect instead of
  restoring what it found. That left the daemon running with no DNS
  configuration at all and no way to notice, so `.ray` names stopped resolving
  the moment the other VPN was switched off and only `ray down && ray up`
  brought them back. The configuration is now checked every few seconds and
  re-installed as soon as it goes missing. A VPN that is holding DNS while
  connected is left alone rather than fought over, and logged once so `ray logs`
  says why `.ray` is quiet.

### Security

- **A mesh SSH connection that never authenticates is now dropped after a
  minute.** There was no bound between accepting a connection and logging in:
  the only timer covered an idle *established* session, was an hour long, and
  was reset by every packet that arrived, so a peer could hold a socket and the
  task behind it open indefinitely without ever proving it was allowed in. That
  also hid a real failure. When the mesh path stops carrying a flow partway
  through the handshake, the client eventually gives up and the person retries,
  while the server sits on the half-open connection with nothing in the log to
  say so. Such a connection is now dropped at the deadline and logged with the
  peer and the address it came from, and the accept-time line carries the source
  port so a stalled session can be matched to a socket.

### Performance

- **Inbound packets are taken from a peer in batches.** A burst from one peer is
  drained in a single pass instead of one wake and one lock per packet, which is
  where the forwarding path spent its time under load. Packets that were held
  while a connection was being dialled are also handed over in one call when the
  connection comes up. Drop behaviour is unchanged: a full send buffer still
  drops the newest packet rather than evicting an older one.

## [0.4.1] - 2026-09-01

### Added

- **`ray status` marks the coordinator, and `ray s` is short for `ray status`.**
  The peer holding the network key now carries a `·coord·` tag on its row, so
  the node that approves joins and signs the roster is visible without asking
  anyone. Your own coordinator role was already in the network header.

- **Android speaks Japanese, Simplified Chinese and Traditional Chinese.** The
  app now follows the phone's language instead of always being English, with
  every screen, notification, tile and share-sheet label translated. Firewall
  vocabulary (`tcp`, `allow`, `deny`) stays as the daemon prints it, so a rule
  reads the same on the phone as in `ray firewall`.

- **`ray files reject <id>`.** Turn down an incoming file offer instead of
  leaving it sitting in the queue. The offer is dropped without being fetched;
  the sender is not told, so it is the same as never picking it up. The
  Android app has had a Reject button on the offer notification for a while,
  and the CLI now matches it.

- **Windows on ARM64.** Releases and nightlies now publish
  `ray-windows-aarch64.exe`, so Snapdragon and other ARM laptops get a native
  binary instead of running the x86_64 one under emulation. CI builds the
  target on every change.

- **An installer for Windows.** `install.ps1` is the counterpart to
  `install.sh`, which only ever covered Linux and macOS. On x64 it downloads
  and runs the MSI; on ARM64, which has no MSI, it places `ray.exe` with the
  matching Wintun DLL beside it and puts the directory on PATH, leaving
  `ray install` to register the service.

  The ARM64 binary is unsigned, and `ray update` does not cover it yet, so it
  is upgraded by re-running the installer.

- **Android: back up and restore your identity.** "You" now has an Identity
  backup card. Backing up asks for a password, encrypts the key with it, and
  hands the result to the system file picker, so it can go to Drive, OneDrive,
  Files, or any other provider on the phone; nothing readable leaves the device,
  and the provider never sees the key. Restoring reads the file back, asks for
  the password, and swaps the identity in, warning first if the phone already
  has one. The file is the same backup code `ray pair backup` prints, so a
  backup made on a laptop restores onto a phone and the other way round.

  A new install offers the restore up front, before the app gives the device an
  identity of its own, so moving to a new phone is the first thing you can do
  with it rather than something to go looking for. Choosing to start fresh, or
  backing out of the restore, leaves the phone as it was and offers again next
  time.

- **Android: an inbound firewall rule can name a peer.** "+ Allow inbound" only
  asked for a protocol and a port, so every rule the app could write applied to
  the whole network. It now has a peer picker listing the network's members,
  defaulting to any peer, and the rule list names the peer a rule is scoped to
  instead of showing its short id.

### Changed

- **`ray kick` asks before removing someone's other devices.** Membership
  follows the user identity, so naming a paired phone removes the laptop it is
  paired to as well. The command said none of that: one name went in and three
  roster rows could go, reported afterwards as "and 2 paired device(s)". It now
  lists every row the kick would take, marks which one is the primary, and waits
  for `y`. A member with a single row is kicked as before, with no prompt.
  `--yes` (`-y`) skips the question for scripts.

- **`ray status` shows a group before its coordinator answers.** Restoring a
  saved network needs its signed record and a coordinator that replies, which
  after a reboot is up to a minute of backoff. Until then the group rendered as
  a bare name and one line of apology, with no address, no members and no join
  code, even though all three sit in the config on disk. It now draws the same
  block a connected group gets, built from the saved roster and marked
  `connecting…`, or `offline` with the reason once an attempt has actually
  failed. Every peer on it reads offline until the roster is confirmed.

- **`ray firewall ssh show` says a node cannot SSH to itself.** Connecting to
  your own mesh address from the box it belongs to is refused: the kernel
  delivers self-traffic over loopback, so it never reaches the mesh SSH server,
  and nothing else is listening on `:22`. The output now says so and points at
  `ssh localhost`, instead of leaving a bare "connection refused" to explain
  itself.

### Fixed

- **Traffic to an unreachable peer no longer grows the daemon's memory.** When a
  packet goes to a peer that is not connected yet, the daemon dials it and holds
  the packets meanwhile so the start of the flow survives. That queue had no
  limit, so anything pointed at a peer that stays offline for the dial timeout
  (a backup, a file copy, a scan) was retained in full. It is now capped per
  peer and for the daemon as a whole, keeping the oldest packets, which are the
  ones a handshake needs; the rest are dropped and counted under a new
  `LazyDialBufferFull` reason in the metrics export and in `ray report`.

- **Android: networks no longer disappear while they reconnect.** The app listed
  only the networks the daemon had finished registering, so a cold start showed
  an empty Networks screen until every restore landed, and a network whose
  restore kept failing was simply absent with nothing to say why. Saved networks
  now stay on the list throughout: "connecting…" while the restore is in flight,
  and "not connected" with the daemon's reason once an attempt has failed, which
  is what `ray status` has always shown. Opening one shows its saved roster
  rather than nothing.

- **CLI text stays readable on light terminals.** Value and headline text was
  hard-coded to near-white grays that vanish on a light background. Both now
  use the terminal's default foreground, which adapts to the theme (headlines
  also stay bold), so `ray status`, tables and invite codes stay legible on
  light and dark terminals alike — without bold body text.

### Security

- **Android no longer sends your keys to Google's backup.** The app allowed
  Android Auto Backup with no exclusions, so the identity key, the device
  certificate and any network you coordinate had their keys copied to the
  account's cloud backup on Android's own schedule, and a device-to-device
  transfer carried them across as well. Restoring that backup onto a second
  phone also left two devices holding one identity, which the mesh cannot
  represent: same address, same node id. The app's private storage is now
  excluded from both cloud backup and device transfer. Settings still restore;
  keys only move when you ask, through the new identity backup. If you have been
  running an earlier version, take a fresh identity backup, and note that
  Google's copy is deleted on its own schedule rather than by the upgrade.

## [0.4.0] - 2026-08-26

Every node upgrades together. The mesh protocol goes from 2 to 5 and peers on
different versions do not connect at all, so a node left on 0.3.x stops seeing
the network rather than degrading, and `ray status` marks it incompatible.
Nothing on disk changes, so upgrading in place keeps your networks, identity
and pairings.

Two more things break across versions. The mesh has no IPv4 any more, so check
what your services listen on before you upgrade (the note under "Rayfish is
IPv6-only" below says what still needs `::`). And a command the daemon rejects
now exits non-zero, where it used to print the rejection and exit 0, which is a
change for any script that only checked the exit status.

### Added

- **Services that listen on IPv4 only are reachable over the mesh.** The mesh is
  IPv6-only, so a peer reaches a service at `[<mesh ip>]:<port>` and a program
  listening on `0.0.0.0` never saw the connection: the port was open in `ray
  firewall`, the name resolved, and the connection was refused with nothing
  saying why. The daemon now answers on the mesh address for those ports itself
  and hands the connection to the local service over IPv4, so
  `curl http://box.ray:4000` works against a server that only speaks IPv4. On
  Linux a port becomes reachable the moment the service starts listening,
  because the kernel says so; on macOS it is picked up within about fifteen
  seconds. It covers TCP listeners on ports below 32768, which is what a
  service someone dials by number is; UDP, higher ports, and hosts other than
  Linux and macOS still need the service on `::`.
  Nothing new is exposed by it: only a service already listening on every
  interface (`0.0.0.0`) is bridged, one bound to `127.0.0.1` is left alone, and
  the firewall decides who reaches it exactly as before. The service sees the
  connection coming from `127.0.0.1` rather than from the peer, so keep
  per-peer rules in `ray firewall` rather than in the application. Turn it off
  with `ray config set v4-bridge off`.
- **Exit nodes tunnel IPv6.** `ray exit-node use` routes your IPv6 internet
  traffic through the gateway and leaves your IPv4 traffic leaving directly,
  which both `ray exit-node use` and `ray exit-node status` say out loud rather
  than leaving you to find out from a leak test. The mesh carries no IPv4, so
  there is no IPv4 for a tunnel to source transit from; claiming your IPv4
  default would take it from whatever else is using the box and send it into a
  hole. Offering an exit node is unaffected.
- **A gateway that cannot carry IPv6 is refused, with a reason.** Gateways report
  whether they have an IPv6 uplink, and ones that do are marked `(IPv6)` in
  `ray exit-node status`. Picking one that reports otherwise is refused rather
  than left to time out. The check runs on every re-apply, not only when you
  pick, so a gateway that loses its uplink stops tunnelling with a message
  instead of silently carrying nothing, and picks the tunnel back up by itself
  when it reports one again. A gateway on a network whose coordinator predates
  this feature reports nothing either way: it stays selectable, since refusing
  would rule out every gateway on such a network, and `ray exit-node use` tells
  you the claim is unverified.
- **DNS follows the tunnel.** While a tunnel is up, the daemon's own DNS
  forwarder is pointed at an IPv6 resolver, so its lookups go through the exit
  rather than around it. On Linux hosts using systemd-resolved or resolvconf,
  applications' non-`.ray` lookups still leave directly, and the daemon logs a
  warning saying so. If you pinned your own resolvers with `ray config set
  dns-upstreams … --replace` and none of them are IPv6, yours are kept rather
  than swapped for public ones: they stay reachable over the IPv4 a tunnel
  leaves direct, so those lookups go around the exit instead of to a resolver
  you did not choose.
- **`ray config set dns-upstreams` takes IPv6 addresses.** Naming only IPv6
  servers no longer lets rayfish take over `/etc/resolv.conf` on a host where it
  found no working resolver of its own: those entries are reachable only through
  the tunnel, so counting them would have taken the file and left the machine
  unable to resolve anything.
- **Android notifies you when someone sends you a file.** An incoming file from
  another peer used to arrive in silence: notifications only covered transfers
  that were already under way, and a file waiting on your decision has no
  transfer behind it yet, so the only place it appeared was the app's own list.
  Sent while the app was closed, it sat there unannounced until you next opened
  it. There is now a notification naming the file, who sent it and how big it
  is, with Save and Reject on it so you can take the file without opening the
  app at all. Files from your own paired devices are unaffected: those are still
  saved automatically and reported as they download.
- **`ray logs`: read the daemon's log without hunting for the files.** The logs
  are root-owned under `/var/log/rayfish` (`/Library/Logs/rayfish` on macOS),
  so until now looking at them meant `sudo cat` and knowing which file, or
  `ray report`, which bundles a week of them into a tarball meant for sharing.
  `ray logs` prints today's, from the daemon over IPC, so it needs no root:

  ```bash
  ray logs                 # everything since the last daily rotation
  ray logs --since 2h30m   # only the last two and a half hours
  ray logs -f              # keep streaming new lines, like tail -f
  ray logs --since 5m -f   # the last five minutes, then keep streaming
  ```

  Output goes through `$PAGER` (`less`) on a terminal and straight through
  when piped or following, so `ray logs | grep peer` and `ray logs -f` both
  behave the way you would expect.
- **Tab completion covers the ids you copy out of a listing.** `ray requests
  <net> accept`, `ray requests <net> deny`, `ray connect approve`, `ray invite
  <net> revoke`, `ray files accept`, `ray files cancel` and `ray firewall
  remove` now complete their argument from what is actually waiting, each
  candidate carrying who or what it refers to, so an id printed one line up no
  longer has to be retyped. `ray requests <net>` joins the other listings in
  being readable by any local user, so the tab answers without sudo; admitting
  still needs root or the operator.
- **Windows x64 support.** Rayfish installs from an MSI as a LocalSystem
  service, puts `ray` on the system PATH, and runs the same commands as on Linux
  and macOS. IPC is a named pipe authorized by Windows SID, on the same terms as
  the Unix socket: the listings any local user can read elsewhere are readable
  there too, and changing anything needs an elevated Administrator or the
  account named by `ray set-operator`. The tunnel is Wintun (pinned and
  signature-checked at build time), and routes, DNS and search domains are set
  up on the Rayfish adapter only, leaving the rest of the machine's
  configuration alone. `ray update` upgrades in place through the MSI. Three
  gaps in this first port:
  `ray firewall ssh` is not available on Windows, tab completion is not
  installed there at all (PowerShell reads completions from a profile script
  rather than from a directory a shell already searches), and the MSI is not
  yet code-signed, so the first install goes through a SmartScreen warning.

### Changed

- **A join with no `--hostname` takes this machine's name.** `ray create` and
  `ray join` used to fall back to a random noun, so `ray status` on a fleet read
  as a list of animals nobody could match to a box. They now use the machine's
  own hostname, folded into a mesh name (`Alice's MacBook.local` becomes
  `alice-s-macbook`). A random name is still used when the machine has nothing
  usable to offer (`localhost`, which is what Android reports) and when the name
  is already on the network you are joining, since `laptop-1` would read as the
  name of the `laptop` that is already there. `ray up --hostname <name>` still
  wins over both, and naming one explicitly is unaffected.

- **Rayfish is IPv6-only. Mesh IPv4 is gone.** Every peer had two mesh addresses:
  an IPv4 in `100.64.0.0/10` and an IPv6 in `200::/7`. Only the IPv6 remains.
  It is blake3 of the peer's identity, so it is collision-free, never rotates,
  and is derived locally by every node rather than carried on the wire. `ray
  status`, `ray ping`, Magic DNS, the exit node and the Android app all use it.
  A `.ray` name answers AAAA only; an A query returns NODATA, because there is
  no IPv4 address to give.

  Two consequences worth knowing before you upgrade:

  - **Every node must upgrade together.** The mesh protocol goes to 5 and peers
    on different versions cannot connect at all, so a node left behind stops
    seeing the network rather than degrading. `ray status` marks such a peer
    incompatible, and a join against a network on another version fails naming
    both.
  - **Check what your services listen on.** `0.0.0.0` is the IPv4 wildcard, not
    "any address", so a service bound there has no IPv6 socket of its own. The
    bridge above answers for it on Linux and macOS, for TCP ports below 32768.
    Outside that, bind `::` instead, which accepts both families on Linux.
    Go and Node already do this; nginx needs `listen [::]:80;` adding, and
    `--bind 0.0.0.0` defaults and Docker published ports need the flag changed.
    `ss -tlnp` shows which is which: `0.0.0.0:port` is affected, `[::]:port` is
    not.

- **`ipv6-only` is gone as a setting.** `ray config set ipv6-only` and `ray up
  --ipv6-only` no longer exist, and neither does the startup scan behind them.
  There is nothing left to choose: the overlay never claims `100.64.0.0/10`, so
  sharing a host with Tailscale needs no mode and no configuration. A stale
  `ipv6_only` key in `settings.toml` is ignored rather than an error.
- **Magic DNS answers at `200::53` only.** The old `100.100.100.53` is not used;
  an upgrade strips it from `/etc/resolv.conf` on the way through. Use
  `dig @200::53 <host>.ray`.
- **NetworkManager is no longer used to configure DNS.** Its D-Bus interface can
  only carry an IPv4 nameserver, so it cannot point the system at an IPv6
  resolver. The detection ladder falls through to resolvconf or a direct
  `/etc/resolv.conf`, both of which take either family.
- **The wire is more compact.** Control frames, pairing, `ray connect`, file
  transfer and the signed roster are array-encoded, taking a bit under 30% off
  the largest thing on the wire (a 50-member roster drops from 5194 to 3764
  bytes). Dropping the mesh IPv4 and its collision index takes more off again.
  This is part of what the protocol bump above covers. Nothing on disk changes,
  so upgrading in place keeps your networks, identity and pairings.

- **`ray firewall --help` is grouped, and every help page reads in one pass.**
  The firewall's 13 actions are now listed under Rules, Mode, Coordinator
  suggestions and Mesh SSH, the way `ray --help` has been grouped for a while.
  Everywhere else, a command's one-line summary is now actually one line:
  descriptions that ran to a full paragraph on a single unwrapped line have
  been cut back to a summary, with the detail moved into
  `ray help <command> <action>`, which now wraps to your terminal instead of
  printing one very long line.
- **Four commands moved next to the thing they act on.** `ray connections` is
  now `ray connect` (bare, it lists incoming requests) and `ray connections
  approve <id>` is `ray connect approve <id>`. `ray accept <net> <id>` and
  `ray deny <net> <id>` are now `ray requests <net> accept <id>` and
  `ray requests <net> deny <id>`. `ray auto-update on|off` is now
  `ray config set auto-update on|off`. The old spellings all still work, so
  existing scripts are unaffected; they no longer appear in `ray --help` or in
  tab completion. `ray open` (the `rayfish://` link handler, which nobody types)
  is hidden for the same reason.
- **Android 8.0 (API 26) is now the minimum.** Every notification the app posts
  goes through a notification channel, which is an 8.0 API, so on 7.x the calls
  threw and were swallowed: transfers and incoming files were announced by
  nothing at all, on a build that otherwise looked like it worked. Rather than
  keep a tier where the app is quietly half-functional, 7.x is dropped. Android
  8.0 and later are unaffected.
- **The address on the mobile app's rows is readable again.** A node's only
  address is now a full mesh IPv6, which did not fit on one line beside its
  label, so it was ellipsised in the middle: unreadable, and impossible to check
  against `ray status`. Those rows wrap to a second line instead.
- **The mobile app stops waking the radio every minute.** Every node used to
  re-resolve each network's signed record once a minute, whether or not
  anything had changed, which on a phone is a wakeup per network per minute for
  a day at a time. On Android that poll now runs every 15 minutes and is a
  backstop rather than the mechanism: coordinators push membership changes to
  members directly, and the poll runs immediately when the VPN comes up, so a
  kick, a firewall suggestion or a new member still lands right away. Desktop
  and server nodes keep the 60-second poll.

### Fixed

- **Tab completion works on Debian and Ubuntu.** The zsh stub was installed to
  `/usr/share/zsh/site-functions`, which Arch and Fedora search but Debian and
  Ubuntu do not: those build zsh with its site directory under `/usr/local` and
  give packages `/usr/share/zsh/vendor-completions`. The file was written, the
  install reported success, and pressing tab did nothing, with nothing anywhere
  saying why. The install now reads the real `fpath` off the zsh on the box
  instead of assuming one path fits every distribution, and a stub an earlier
  version left somewhere zsh ignores is cleared out by the next `sudo ray up`
  or `ray update`. Installing for one user (`ray completions zsh --install`)
  writes to a directory no zsh searches by default, so it now checks and says
  so, with the two lines to add to `~/.zshrc`, rather than leaving it to be
  discovered by pressing tab.
- **Two settings changed at the same moment no longer undo each other.** Every
  writer of `settings.toml` read the whole file, changed its one field and wrote
  the whole file back, so a setting saved while another was in flight was
  reverted a moment later by a copy that predated it. Turning on SSH could put
  back the operator uid you had just cleared, and neither command reported
  anything wrong. Reads and writes of the globals now happen under the same
  transaction the per-network files already used.
- **`ray report` no longer fills `/tmp`.** Each report wrote a fresh archive
  under a new name and nothing ever removed the old ones, so a machine that had
  run it often was holding a gzip of a week of debug logs for every run. A new
  report now reclaims that user's previous ones.
- **A saved config survives a power loss.** Writing a config file reported
  success once the bytes reached the operating system, which is not the same as
  reaching the disk: a machine that lost power seconds later came back with the
  file's previous contents, or with the file missing entirely, and nothing had
  failed anywhere to say so. The write now waits for the file and its directory
  entry to be durable, and reports an error if either cannot be.
- **Two settings saved at the same moment no longer corrupt each other.** Every
  config write goes to a temporary file that is then renamed into place, and the
  temporary name was shared by everything writing that file in the daemon. Two
  saves landing together wrote into the same temporary file and renamed each
  other's half-written copy over the real one, so a config could come back as a
  mixture of two saves or fail with a missing-file error.
- **Per-network settings survive a restart and a reconnect.** The ephemeral TTL
  set with `ray net config <net> ephemeral-ttl` silently stopped applying after
  the daemon restarted, and a network's admin list was cleared every time a
  member reconnected. Both were rewritten wholesale each time the mesh saved a
  network, so anything set on the node was replaced by whatever the reconnect
  happened to carry. A save now touches only the fields it owns.
- **A co-coordinator is no longer demoted by reconnecting.** The saved network
  key was overwritten with the key from the handshake, so a node that had been
  granted co-coordinator lost the grant on its next reconnect. Nothing was said
  at the time; the powers were simply gone. The saved key is now kept until a
  fresh grant replaces it.
- **Android: `.ray` names now open in Chrome on an IPv4-only network.** The
  browser showed `DNS_PROBE_FINISHED_NXDOMAIN` for a name that every other app
  on the phone resolved fine. Chrome only asks for an IPv6 address once it has
  checked that IPv6 works, by connecting to a fixed global address, and on a
  Wi-Fi with no IPv6 that check failed. It then asked for an IPv4 address alone,
  which the mesh does not have and never will, so nothing on the mesh was
  reachable by name from the browser. The tunnel now carries a route for that
  check, and only on networks with no IPv6 of their own. Real IPv6 traffic is
  untouched.
- **Android: "Send diagnostics" now actually sends the diagnostics.** The button
  reported success and delivered an empty report: the log snapshot, the node
  health block, and the install and transport tags were all attached to the
  event in a way the Sentry SDK dropped on the way out, so every report for the
  past month arrived as a bare "rayfish diagnostics" line with nothing in it.
  There was no way to tell from the app, since the report itself went through.
  The same loss applied to the automatic report a node sends when it fails to
  start, which is the one report nobody is around to notice is empty. Both now
  carry their logs. A report that Sentry refuses also says "Diagnostics
  unavailable" instead of claiming it was sent.

- **A network running a different mesh protocol version no longer disappears
  from `ray status`.** Rejoining a saved network stopped at the version check, so
  a network whose coordinator had moved to a newer (or older) protocol was never
  registered and was listed nowhere at all: it read as gone, not as out of step.
  Such a network now appears marked `incompatible`, saying which version it runs
  and which your build speaks, with the same `ray update` nudge an incompatible
  peer already gets. Its peers stay unreachable, since the version gate is what
  it always was, and the daemon keeps watching: the network goes back to normal
  on its own once its coordinator republishes at a version you speak. A
  first-time `ray join` against such a network still fails with the version
  message, because there is no way for its coordinator to admit you.

- **`ray status` shows saved networks the daemon never brought up.** It looked
  for them in the config directory of whoever ran it, which on macOS is not the
  daemon's (the daemon runs as root, so its config lives under `/var/root`), and
  found an empty one it had just created. Any network whose restore was failing
  was therefore missing from the output entirely rather than listed as inactive.
  The daemon now reports them itself, along with why the last restore attempt
  failed, so the reason is on screen instead of only in the log.

- **A kicked member now actually leaves the network.** `ray kick` removed the
  member from the roster and cut its connection, but never told it *which*
  network it had been removed from: a connection close code cannot name one. The
  kicked node fell back to noticing at its next group poll, and all that does is
  stop polling, so the network stayed in `ray status` and on disk with the roster
  frozen at the moment of the kick: joined-looking, carrying no traffic, and
  needing a manual `ray leave` to clear. It now receives the same in-band,
  network-scoped notice the automatic (`ray ephemeral`) removal has always sent,
  confirms it against the signed record, and leaves that one network on its own.
  Other members were never affected: they reconverge from the published roster.

- **`ray` exits non-zero when a command fails.** Every command that talks to the
  daemon printed a rejection to stderr and then exited 0, so `ray join` on a
  spent invite, `ray exit-node use` on a gateway that cannot carry IPv6, and
  forty-odd others reported success to whatever ran them. They now exit 1.
  Scripts that only checked the exit status were being told every command
  worked; scripts that deliberately relied on the old behaviour will need
  updating. A reply the CLI does not recognise, which is what a `ray` binary
  and a daemon on different versions produce, exits non-zero for the same
  reason and now names the version skew as the likely cause.
- **Taking over `/etc/resolv.conf` no longer breaks DNS on a NetworkManager
  host that runs its own resolver.** With NetworkManager in `dns=dnsmasq` mode,
  the server rayfish found in `resolv.conf` is NetworkManager's own local
  forwarder, and telling NetworkManager to stop managing DNS is exactly what
  stops it. Rayfish checked for a working upstream *before* that, took the file
  over on the strength of a resolver it then shut down, and left the host unable
  to resolve anything outside `.ray`. The check now runs on both sides of that
  step, and the difference between them is the verdict: if servers that were
  answering a moment earlier stop, rayfish hands the file back and refuses the
  takeover with the reason, leaving the host with working DNS and no Magic DNS.
  A host with no working DNS to begin with (mid-boot, a link still associating)
  is an ordinary retry rather than that verdict, and the verdict itself has to
  hold twice before rayfish stops trying, so a passing failure no longer costs
  you Magic DNS until the next restart.
- **macOS: `ray down` no longer leaves the machine pointed at a dead resolver.**
  Bringing the data plane down removed rayfish's DNS configuration and then
  immediately wrote part of it back, so the Mac was left with a resolver entry
  naming an address that stops answering the moment the tunnel interface goes.
  With an exit node selected it was worse: the entry it restored was the
  catch-all one, so every name on the machine went to it, not just `.ray`.
- **macOS: a host that both offers and uses an exit node no longer advertises
  IPv6 it cannot carry.** Checking for an IPv6 uplink asked the routing table,
  which by then answered with the machine's own tunnel. It published itself as
  IPv6-capable on the strength of that, and clients that believed it got a
  tunnel with nowhere to send their traffic.
- **Offering an exit node no longer turns the host into an IPv4 router.**
  `ray exit-node allow` enabled IPv4 forwarding and installed an IPv4 NAT rule
  for `100.64.0.0/10` alongside the IPv6 ones. The mesh carries no IPv4, so
  there was nothing of ours for either to act on. On macOS and FreeBSD the NAT
  rule matched on the uplink rather than on the rayfish interface, so the only
  traffic it could still have caught belonged to another VPN sharing the host.
  Both are gone; teardown still restores the IPv4 forwarding setting, so a host
  that enabled it under an older release is put back as before.
- **Re-applying an exit node no longer lets traffic out around the tunnel while
  it rebuilds.** Every `ray exit-node` command, and every roster change that
  reaches a live tunnel, rebuilds the routing rules. The catch-all that sends
  traffic into the tunnel was torn down first and re-added last, so anything
  sent in between left the physical uplink with the host's own address. It now
  stays in place across the rebuild.
- **Using an exit node no longer cuts off another VPN on the same host.** The
  full tunnel's routing rules sit above the ones Tailscale (and anything else
  doing policy routing) installs, and their routes live in a table of their own
  rather than the main one, so turning our tunnel on black-holed them entirely.
  Their routes are now copied into the tunnel's own table, and their
  destinations are directed there, so that VPN keeps working. This covers
  connections that arrived over it too: an SSH session into this host over its
  Tailscale address used to die the moment `ray exit-node use` ran, because the
  replies are sourced from that address and took a rule that looks up the main
  routing table, where the route isn't.
- **`ray exit-node status` says when the exit node you picked is not actually
  carrying anything.** The selection is config and the tunnel is kernel state,
  and they are allowed to differ: a gateway that stops being usable does not
  clear your selection, so you can still see what to change. But the line read
  `using: <peer>` either way, while every packet left directly. It now says the
  selection is not in effect and why (the routing rules would not install, the
  data plane is down, the peer is not in the roster yet, or the gateway cannot
  carry the family this node tunnels).
- **A coordinator restart can no longer erase a healthy network roster.** If
  the signed membership blob was temporarily unavailable at startup, a
  coordinator fell back to its stale config copy and immediately published it
  as authoritative; that copy could contain only the coordinator, making every
  member disappear. Coordinator restore now republishes only a complete blob:
  an authored snapshot whose publication was interrupted, the current signed
  record, or its last cached content hash.
- **`.ray` names now resolve alongside another VPN that manages
  `/etc/resolv.conf`.** On a host with no DNS manager (no systemd-resolved in
  the resolution path), Rayfish and a VPN like Tailscale both want that file.
  Rayfish used to refuse it and `.ray` names stopped resolving for anything
  that goes through the system resolver, and in the other start order the two
  overwrote each other every few milliseconds. Rayfish now shares the file
  instead: its resolver goes in ahead of the other VPN's, the other VPN's stays
  behind it as the next nameserver, both sets of search domains are kept, and
  everything outside `.ray` is forwarded to it. Both meshes resolve, whichever
  VPN wrote the file last. Rayfish writes at most once a minute, so the two
  cannot spin against each other, and it goes back to managing the file alone
  once the other VPN leaves.
- **The other VPN's names keep resolving too.** Sharing `/etc/resolv.conf`
  means Rayfish is asked first for every name on the host, including the other
  VPN's. Rather than relay those, Rayfish declines anything outside `.ray`, and
  the system resolver asks the next server in the file, which is the other
  VPN's. Its own DNS behaviour applies unchanged, nothing is proxied through
  Rayfish, and the two cannot end up forwarding to each other in a circle.
- **DNS comes back when the other VPN leaves.** Neither VPN overwrites a
  `/etc/resolv.conf` the other is holding, so one that shuts down leaves its
  resolver named in a file nobody will correct. Rayfish now notices that
  resolver has stopped answering and releases DNS, so the host regenerates the
  file and Rayfish takes it over again, instead of the machine being left
  pointed at a server that is gone.
- **Shutting down no longer takes the other VPN's DNS with it.** When Rayfish
  shares `/etc/resolv.conf`, `ray down` (and a crash, and a restart) removes
  only the lines Rayfish added, leaving the other VPN's resolver and search
  domains in place, rather than restoring a snapshot of the file from before
  either VPN was on the host.
- **Bare hostnames now resolve on hosts without a DNS manager.** `ping box`
  and `ssh box` worked through systemd-resolved but not on a machine where
  Rayfish manages `/etc/resolv.conf` or registers with `resolvconf`: the
  `<network>.ray` and `ray` search domains were only ever handed to
  systemd-resolved, so on those hosts only the full `box.homelab.ray` resolved.
  They are now written wherever DNS actually lives, and follow every join and
  leave.
- **Rayfish says so when another VPN's resolver outranks it.** With
  `resolvconf` in the path, both VPNs register a resolver and the system tries
  them in order, stopping at the first that answers. Second place never sees a
  `.ray` query, and Rayfish reported success anyway. It now logs which resolver
  is ahead of it and what to do about it.
- **The metrics endpoint no longer answers the local network.** The Prometheus
  exporter bound `0.0.0.0:9090`, so any device on the same Wi-Fi could read
  it. Its counters name every peer by mesh IP with per-peer round-trip times
  and traffic volumes, which is a usable picture of who a node talks to and
  when. It now binds `127.0.0.1:9090`. Scraping from the same machine is
  unaffected; if you scraped a node remotely, reach it over the mesh.
- **The mobile app no longer runs a metrics collector.** The Prometheus
  exporter and its per-peer sampling loop were started on Android too, waking
  the app every 60 seconds to measure connections for an endpoint that
  nothing on a phone can scrape. Neither is started there now.
- **Membership changes reach devices that aren't currently connected.** A
  coordinator's kick, firewall suggestion or roster edit was only delivered to
  peers holding a live connection at that moment. Phones and other on-demand
  nodes drop their links after a couple of idle minutes while remaining
  reachable, so they routinely missed the notification and worked from a stale
  roster until their next poll. Coordinators now dial those members to deliver
  it. Devices that are genuinely offline are left alone for five minutes
  between attempts rather than being re-dialed on every change.

### Security

- **Unprivileged report requests can no longer overwrite root-owned files.**
  Diagnostic bundles now use unpredictable, exclusively created paths and set
  ownership through the open file descriptor, so a symlink planted in `/tmp`
  cannot redirect the root daemon's report output.
- **A diagnostic bundle is no longer readable by other users on the machine.**
  `ray report` packs the daemon's debug logs, status dump, peer ids and mesh
  IPs, and anyone with a local account can ask for one. The finished archive
  was left world-readable in `/tmp`, so one user running `ray report` handed
  all of that to every other user on the box. The bundle is now owned by
  whoever asked for it and readable by them alone.
- **Android: a device identifier no longer leaks onto unrelated crash reports.**
  The install id and network transport meant for diagnostics reports were being
  written somewhere longer-lived than the report itself, and turned up on an
  unrelated crash captured seconds later. They are now attached to the one event
  they belong to and to nothing else.

- **A peer could get past the inbound firewall with a fragmented IPv6 packet.**
  The packet parser read the protocol and ports at fixed offsets, so any packet
  carrying an IPv6 extension header (a fragment, hop-by-hop, routing or
  destination-options header) was recorded as protocol 44 with no ports. That is
  a single connection-tracking entry matching *every* such packet from that peer,
  so one ordinary outbound fragment (any UDP send larger than the 1280-byte
  tunnel MTU) opened a 30-second window in which that peer could reach any local
  port, whatever the firewall said. The parser now walks the header chain to the
  real protocol, so a chained packet is classified on its own ports. Fragments
  are refused outright, first one included: a fragment after the first carries no
  transport header to classify, and forwarding the first one alone would only put
  a datagram on the wire that the peer can never reassemble. So a datagram large
  enough to be fragmented does not cross the mesh. Lower your application's
  datagram size or let TCP
  handle it. Refusals are counted as `malformed` drops in `ray status`, so
  traffic that stops this way is visible rather than silent.
- **An exit node no longer gives its clients a route onto its own network.** A
  gateway refused to forward traffic into private IPv4 ranges, loopback and
  link-local, but an IPv6 LAN is normally a *global* prefix handed out by the
  ISP, which none of those checks can recognise. A client of the exit node could
  therefore reach every other machine on the gateway's LAN. The gateway now reads
  the prefixes it is directly attached to and refuses transit into them, which is
  what the IPv4 side already had for free.
- **Knowing a network's room id no longer lets a stranger talk to it.** A mesh
  control message is addressed to a network by its public key, and that key is
  a discovery key by design: it is in every invite code and it is the address
  the network publishes under. Nothing checked that the sender of such a
  message was actually in the network it named, so anyone who had ever seen an
  invite could reach the handlers meant for members. They are now refused
  unless the sender is on that network's roster, apart from the three messages
  by which a peer that is not on it yet legitimately makes contact (a join
  request, a hello, and a network-signed record, which is verified against the
  network key regardless of who carried it).
- **A device certificate is verified before it can speak for its user.**
  Certificates bind a device key to a user identity, and that binding is what
  the inbound firewall, mesh SSH authorization, and own-device file
  auto-accept match on. A peer that presented a certificate under its own key
  had that certificate recorded without its signature being checked, so an
  unsigned one naming somebody else handed the sender that person's firewall
  rules and SSH access on the receiving node. Certificates are now verified on
  every path, and one revoked with `ray unpair` grants nothing even though its
  signature stays valid forever.
- **Only a coordinator can say who was admitted.** The message announcing a new
  member was accepted from any sender. Acting on it seats the named peer at an
  address the message chose, publishes its `.ray` name, and routes to it, so an
  entry in a node's `.ray` DNS was something a stranger could place there until
  the next roster sync. It is now honored only from a coordinator.
- **A signed membership record cannot be rolled back to an older one.** A
  signature says who wrote a record, never when, and an old record for a network
  stays valid forever. Nodes compared only whether a record differed from the
  one they held, so replaying a copy the network had published earlier (which
  anyone holding the room id could have fetched) re-seated removed members,
  restored revoked devices, and reverted the suggested firewall. Records are now
  accepted only if they were authored after the last one applied, on both the
  mesh and the lookup path.
- **A pairing ticket now expires.** Opening a pairing session and never
  completing it left the daemon willing to certify a new device for whoever
  presented the ticket, indefinitely. Tickets are good for five minutes.
- **A `ray connect` link hands its key to the one peer it was made for.**
  Approving a direct connection makes the other peer a co-coordinator, since
  the link is symmetric. That rule keyed on the network rather than the peer,
  so anyone approved onto that network afterwards silently received the network
  key as well. The grant now follows the peer the link was created for.
- **A wrong guess no longer closes an open pairing window.** The pairing secret
  was consumed before it was compared, so any dial carrying the wrong bytes
  ended the pairing session and the real device had to start over. The secret
  now survives a mismatch, and the comparison is constant-time.
- **Queues a stranger could grow without limit are now bounded.** Incoming
  `ray connect` requests and incoming file offers are both capped the way
  pending join requests already were, dropping the oldest unanswered entry
  rather than growing forever on a dial anyone can make.
- **A leave from a peer that was never a member costs nothing.** Such a message
  still made a coordinator re-sign and republish its membership record and
  notify every member, each of whom answered with a lookup of their own. It is
  now ignored.

## [0.3.0] - 2026-08-15

Peers on 0.2.x still connect: the mesh protocol is unchanged (`rayfish/mesh/2`),
and the signed roster only gained an optional field older builds ignore. Two
things do break across versions. `--json` goes after the command now
(`ray status --json`, not `ray --json status`), and an invite code minted by
this build cannot be redeemed by a peer still on 0.2.x.

### Added

- **Run alongside Tailscale (or any VPN on `100.64.0.0/10`), without setting
  anything up.** Both claim that range, so until now one of the two lost its
  IPv4 half and the daemon refused to start. It now notices the other VPN at
  startup and runs the data plane over `200::/7` only, leaving the CGNAT range
  to it, saying so in the log and marking it `ipv6-only on (auto)` in
  `ray status`. Everything keeps working over IPv6: peers, mesh SSH, file
  transfer, and `.ray` names, which answer AAAA only so nothing hands an app an
  address that goes nowhere. Peers are told, too, so they stop handing out
  yours. Exit nodes are the exception; `ray exit-node use` says so.

  The mode ends when the other VPN does, since nothing is written to your
  config. To pin it either way: `ray config set ipv6-only on` keeps it on
  regardless, and `off` restores the old behaviour of refusing to start on such
  a host. `auto` (the default) hands the decision back to the daemon.

- **IPv6-only mode on Android**, under **You**, as Auto / On / Off with Auto the
  default. The case there is not another VPN (Android runs one at a time) but a
  carrier that hands the phone a `100.64.x.x` address of its own, which the
  tunnel would otherwise swallow whole. On Auto the app checks the device's own
  addresses each time the node starts and switches only when it finds one, so
  the mode follows the network you are on: the card says which way it went.
  Changing it reconnects, because the tunnel's addressing is fixed when it is
  built, so the node is rebuilt and the VPN comes back if it was on.

- **Tab completion, already installed.** The installer and `sudo ray up` write
  completion scripts for bash, zsh and fish into the directories those shells
  already search, so there is nothing to source and no rc file to edit: open a
  new shell and press tab. Completion is live rather than a frozen script, so it
  offers the networks and peers you actually have (`ray leave <TAB>`,
  `ray ping <TAB>`, `ray exit-node use <net> <TAB>`), scoped to the network you
  already named on the line, with each peer's mesh IP and state alongside it.
  Fixed-choice arguments (`in`/`out`, `allow`/`deny`, `on`/`off`, protocols)
  complete too. `ray config set <TAB>` lists every settings key with its
  one-line description, and `ray config set <key> <TAB>` offers that key's
  values where it has a fixed set (`on`/`off`, `allow`/`deny`) and stays out of
  the way where it doesn't. A tab never starts the daemon and gives up rather
  than blocking your shell if it is wedged. `ray uninstall` removes the
  scripts; `ray completions --install` sets them up on a binary-only install.

- **Mesh SSH supports port forwarding.** `ssh -L`, `ssh -D` and `ProxyJump`
  through a mesh host work now. Before, the embedded SSH server had no handler
  for forwarded connections, so every one of them was refused with "channel N:
  open failed: administratively prohibited" while the shell on the same
  connection kept working. Any peer allowed to log in can forward; the target
  socket is opened by the daemon on the remote host, so it reaches loopback-only
  services there, the same as a shell on that host.

- **Mesh SSH supports reverse forwarding, unix sockets and agent forwarding.**
  `ssh -R` publishes a port (or a unix socket) from your machine on the remote
  one, `ssh -L <port>:/path/to.sock` reaches a socket like docker's or
  gpg-agent's, and `ssh -A` gives the session an `SSH_AUTH_SOCK` that talks back
  to your agent, so keys stay on your machine. Reverse forwards bind loopback on
  the remote host, matching sshd's default `GatewayPorts no`. A socket forward
  is allowed only where the account you logged in as could have used or created
  that socket itself, so the root daemon doing the work grants nothing extra.

- **A mesh SSH login is a real login now.** An interactive session goes through
  the host's `login(1)`, so it gets what a directly-spawned shell skipped: the
  PAM account check (a locked or expired account is refused instead of let in),
  a proper PAM/logind session with its `XDG_RUNTIME_DIR` and resource limits,
  the utmp/wtmp records behind `who` and `last`, `/etc/nologin`, and the motd.
  Root sessions and non-interactive commands still spawn the shell directly:
  `login` refuses root on a pseudo-terminal, by hanging rather than failing.
  Set `RAYFISH_SSH_NO_LOGIN=1` on the daemon to turn the handoff off.

- **Sessions know they are remote.** `SSH_CONNECTION`, `SSH_CLIENT` and (on a
  terminal) `SSH_TTY` are set, so prompts, `screen`, and scripts that check
  whether they are running over SSH behave the way they do everywhere else.

- **Mesh SSH passes locale environment variables and signals.** `SendEnv` /
  `SetEnv` of `LANG`, `LC_*`, `TZ`, `TERM` and `COLORTERM` reach the session
  (anything else is refused, since it would let the other side steer your login
  shell), a client's signal request reaches the running process, and a process
  killed by a signal is reported as that signal instead of a made-up exit code.
  X11 forwarding is still not supported, but `ssh -X` now says so instead of
  waiting on a reply that never came.

- **`ray mdns scan` lists the rayfish nodes on your LAN.** mDNS discovery has
  always run in the background, but it only fed the connection layer: there was
  no way to see what it found. The scan shows each neighbour's id, addresses,
  how long ago it was seen, and whether you already share a network with it.
  `ray status` grew a "nearby" block listing the ones you are not connected to
  (up to five, then it points at the scan), so a new machine on the LAN is
  visible without knowing the command exists. Seeing a node grants it nothing:
  it is a sighting, not a relationship.

- **`ray connect` accepts a LAN neighbour's id.** Passing an id from `ray mdns
  scan` dials that peer straight over the local network, skipping the DHT
  contact lookup, so two machines can link up on a LAN with no internet.
  Approval is unchanged: the other side still has to run `ray connections
  approve`. Note this means anyone on your LAN can send you a connect request
  without knowing your contact id, so rotating that id no longer stops local
  requests. They still cannot link to you without your approval.

- **Service management works on Linux without systemd.** `ray up`, `install`,
  `start`, `stop`, `restart` and `uninstall` now detect the host's init system
  and install the matching service: a systemd unit, an OpenRC service (Alpine,
  Gentoo), or an LSB SysV init script (MX Linux, Devuan, antiX). Previously
  every one of these commands shelled out to `systemctl` and failed with
  "systemctl not found" on a non-systemd host. If none of the three is
  recognised, the error now tells you to run `sudo ray daemon` directly instead
  of leaving you to guess. Under SysV init nothing supervises the daemon, so
  `ray up` says so: a crash stays down until the next `ray start`.

- **Android: toggle the tunnel from quick settings.** Rayfish now offers a
  quick settings tile, so the tunnel goes on and off from the shade without
  opening the app. Turning it off there does exactly what the app's toggle and
  the notification's "Disable" button do, so files keep working with the VPN
  off unless you asked to go fully offline when disabled. The tile shows
  whether the tunnel is actually up, not just whether it was asked for. On a
  device that has not granted the VPN yet, the first tap raises the system
  consent dialog and then brings the tunnel up; after that the tile does its
  work without opening anything.

- **The Android app can cancel a queued send.** A send waiting on a peer that
  hasn't picked it up now shows under Notifications with a Cancel button, the
  same thing `ray files cancel` does on desktop. Only works before the offer
  reaches the peer: once it lands, the file is theirs to accept or decline.

- **A "Share services" toggle on each network card in the GUI.** One click
  allows the network's peers to reach every TCP service on this machine (the
  firewall otherwise denies unsolicited inbound, so a freshly joined server is
  unreachable beyond ping). The toggle shows the current state, asks before
  opening or closing, and maps to a single inbound allow rule you can also
  manage from `ray firewall`.

### Changed

- **`ray config get`/`set` now reaches every single-value setting**, not just
  the relay/DNS ones: `firewall.enabled`, `firewall.reject`,
  `firewall.default-in`, `ssh`, `mdns`, `download-dir` and `download-user` are
  all settable by name. The dedicated commands (`ray firewall off`,
  `ray firewall ssh on`, `ray files download-dir`, `ray mdns off`, …) are
  unchanged and still the recommended spelling; they now share one code path
  with `ray config`, so a setting behaves the same whichever way you write it.
  A bare `ray config get` prints all twelve, and `ray config set --help` lists
  each key with a one-line description, so nothing is reachable only by
  guessing its name.

- **`ray firewall default ALLOW` is accepted**, matching
  `ray config set firewall.default-in ALLOW`. The two spellings of the same
  setting disagreed on capitalisation.

- **A mistyped config key is reported by name, even with the daemon stopped.**
  `ray config get|set|unset <key>` checks the key before it connects, so a typo
  reads as "unknown config key: …" with the list of valid ones instead of
  "rayfish daemon is not running". A request the daemon cannot decode at all now
  comes back as an error rather than a closed connection, which the client could
  only report as "connection closed".

- **`ray -h` groups its commands instead of listing all 44 in one run.** The
  list is now broken into Networks, Members & access, Devices & links, Files,
  Policy, Service, Diagnostics and Setup, so you can find the command you want
  by looking in the obvious place rather than reading the whole page. Each
  command is described in one line that fits an 80-column terminal, where
  several used to be full paragraphs that wrapped; the detail they carried moved
  to `ray help <command>`, which the foot of the page now points at.

- **`--json` is only accepted by the commands that produce JSON.** It used to be
  accepted everywhere and honoured by 16 commands, so `ray version --json` and
  `ray up --json` printed their usual text and gave no hint that the flag did
  nothing. Those now report an unknown argument, and `--json` is listed only in
  the help of commands that support it. **This is a breaking change** if you
  wrote the flag before the command: `ray --json status` no longer parses, and
  becomes `ray status --json` (the form the docs already used, and the one the
  error message suggests). Writing it after a subcommand's action, as in
  `ray firewall show --json`, is unaffected.

- **Magic DNS falls back to your normal DNS for any name the mesh doesn't
  hold.** A network named `dev` used to be registered with the OS as its own
  domain, so every lookup under it, `zed.dev` included, was captured by rayfish
  and answered NXDOMAIN instead of going to the real internet. Rayfish now
  answers only names its roster actually has, and hands everything else to the
  system resolver: `zed.dev` reaches the real site, while a peer named `box` on
  network `dev` still resolves as `box`, `box.ray`, `box.dev` and
  `box.dev.ray`. The `.ray` suffix itself stays rayfish's either way: a name
  under it that no peer holds is failed here rather than asked of a public
  resolver, so it starts resolving the moment the peer appears instead of
  staying cached as missing for up to a day. Bare network names are no longer
  registered with the OS, so
  the suffix-less `<host>.<network>` form works where rayfish sees all your
  queries (the resolv.conf backend, an active exit node, Android) and `.ray`
  works everywhere. One consequence worth knowing: if a peer's name matches the
  public name you wanted (a peer literally called `zed` on network `dev`), the
  peer wins; use the public FQDN or rename the peer.

- **Android crash reports now say how the app died when it dies silently.** A
  low-memory kill or a background stall used to leave either nothing at all or a
  report with no indication of what was stuck, which is the difference between a
  bug that can be fixed and one that can only be guessed at. Reports now carry
  Android's own record of the exit, including which component was busy. Still
  covered by the crash reporting toggle in You: turn it off and nothing is read
  or sent.

- **Android transfer notifications show the percentage next to the progress
  bar.** A bar on its own says something is moving but not how far along it is,
  and on a large file it can look stuck.

- **The `ray gui` dashboard got a redesign.** The overview now shows live data
  instead of raw command output: a mesh map of your peers, per-network peer
  tables with connection type and latency, and pending items (join requests,
  firewall suggestions, file offers) as one-click chips. Status refreshes
  quietly every few seconds, network name fields auto-complete, IPs and the
  contact id copy on click, and the join form now labels `--name` as
  "local name" so it is no longer mistaken for the device hostname.

- **`RAYFISH_CONFIG_DIR` works on every platform.** The variable used to be read
  only on Android, so there was no way to point a desktop daemon at a config tree
  outside `/etc/rayfish` (Linux) or `~/.config/rayfish` (macOS). Set it and both
  the daemon and the CLI use that directory instead, which makes side-by-side
  test nodes and non-standard install layouts possible. The daemon and the CLI
  have to agree, so export it in the service environment as well as your shell.
  Leaving it unset (or empty) keeps the previous per-platform paths exactly.

- **Invite codes carry a checksum.** A code that lost or gained characters on
  its way through a chat client now fails immediately with "invalid invite
  code" instead of decoding into a well-formed invite for a network that
  doesn't exist, which surfaced later as a confusing join failure. Codes minted
  by older builds still work; codes minted now are four characters longer, so a
  peer on a build older than this one cannot redeem them.

### Fixed

- **A host whose own DNS is broken no longer takes Rayfish down with it.** The
  daemon looked up the relay and the discovery server through whatever
  `/etc/resolv.conf` named, so a machine whose nameserver had stopped answering
  got no relay connection, no record publishing, and a `ray join` that failed
  with a DNS error there was nothing to do about. It now keeps its own short
  list of resolvers for those two names: your configured `dns_upstreams` first,
  then the host's, then a public resolver as a last resort, so the node still
  reaches the network while the host's DNS is down. Only Rayfish's own
  infrastructure names go there, never anything from the mesh or from your
  traffic, and `ray config set dns-upstreams <ip> --replace` pins it to servers
  you name. This also settles a chicken-and-egg case: a daemon that started
  while its own Magic DNS address was still listed in `resolv.conf` (after a
  crash, or a restart before the file was restored) used to wait for the tunnel
  it was trying to bring up.

- **A network a peer has left no longer blocks traffic to that peer.** Where you
  shared two networks with someone and they left one without you hearing about
  it — they were offline, or you hold the network so nothing corrects your
  roster — every packet to them was stamped with the network they had left, and
  they dropped all of it. Their `.ray` names still resolved, so it looked like
  the mesh was up and the connection simply timed out both ways, and deleting
  the leftover network fixed it instantly. Traffic is now attributed to a
  network the peer agrees you share, and the log names the one that fell away.

- **`.ray` names now resolve on macOS in IPv6-only mode.** `ssh <host>.<net>.ray`
  failed with "nodename nor servname provided" on a Mac sharing the host with
  another VPN, while `dig` against the same resolver answered instantly: macOS
  was never asking us for AAAA records, and AAAA is the only answer that mode
  has. It asks for both families now. The mesh range being `200::/7` had nothing
  to do with it; macOS was declining to ask because our resolver's service
  published no default route and so did not count as having IPv6 at all. The
  service now says it has one, while ranking itself so it can never become the
  primary route or take over the host's IPv6 traffic. Another VPN's DNS, routes
  and search domains are untouched.

- **Direct connections over IPv6.** The daemon bound a UDP socket for IPv4 only,
  so a peer on an IPv6-only network could be reached through a relay and never
  directly, and this node offered no IPv6 address for others to try. Both
  families are bound now, on any interface. A host with IPv6 disabled is
  unaffected: that bind is allowed to fail.

- **A tailnet address is no longer published in your public record.** A host
  running Rayfish next to Tailscale advertised its `fd7a:115c:a1e0::/48` address
  as a way to reach it. No peer could route to it, and it told anyone reading
  the record that the tailnet exists.

- **Two VPNs no longer fight over `/etc/resolv.conf`.** Where Rayfish manages
  that file directly and re-asserts it on every write, another VPN doing the
  same thing meant the pair rewrote each other and the host's DNS came and went.
  Rayfish now leaves the file to whoever holds it and says what to do instead.

- **A clash on `100.64.0.0/10` is now detected on a stock server.** The startup
  check shelled out to `ifconfig` and treated a missing binary as "no clash", so
  on hosts without net-tools (most of them) Rayfish started anyway and quietly
  lost its IPv4 half to the other VPN. It reads the kernel's address list now.

- **The host-firewall warning now reads the ruleset that actually applies.** It
  always checked `iptables`, but in IPv6-only mode mesh SSH listens on IPv6, so
  a host with a default-DROP `ip6tables` policy was told everything was fine and
  `ssh` hung with no explanation. It reads `ip6tables` in that mode, and the
  command it prints opens the right family.

- **An exit node no longer masquerades another VPN's traffic.** The NAT rule
  matched any packet sourced from `100.64.0.0/10`, a range Rayfish does not own
  exclusively, so a host acting as both a Rayfish exit node and a Tailscale
  subnet router NAT'd the other's forwarded traffic too. It now matches only
  what arrived on the Rayfish interface.

- **On Android, Rayfish comes back after being turned off with "go fully
  offline when disabled" set.** Turning it back on could leave the phone
  offline for good: the previous node released its blob store only after the
  fact, if at all, and a start that overlapped it waited for a database lock
  that was never coming, with nothing in the app to say so. Stopping now
  releases the store before it returns, starting gives up rather than waiting
  forever, and a start that does fail is reported instead of passing in
  silence.

- **On Android, moving between networks no longer leaves the phone on dead
  sockets.** Only a full network switch was forwarded to the core, so a Wi-Fi
  roam between access points, a DHCP renew or an address change on the same
  network went unnoticed and the phone stayed invisible to its peers. Those
  changes now rebind, and turning Rayfish off and on does too, so the obvious
  thing to try when peers look disconnected actually recovers it.

- **A mesh SSH terminal session can no longer go silent while its shell keeps
  running.** If the program on the far end closed and reopened its terminal
  while starting up, the daemon's read of the pseudo-terminal ended there and
  nothing it printed after that reached you, with the session apparently hung.

- **A dropped mesh SSH connection no longer leaves your login shell running.**
  When a session channel closed, or the whole connection went away, whatever was
  running under it kept running on the remote host. It now gets hung up, the way
  a stock sshd does.

- **Mesh SSH serves every session on a multiplexed connection, not just the
  first.** With `ControlMaster` (`ssh -M`, and every tool that reuses one
  connection, such as Zed remote development) only the first command ran: each
  later one hung forever with no output, no exit status, and no error on either
  side. The server kept the login and channel state in one slot per connection,
  so the first session consumed it and the rest quietly started nothing.
  Sessions are now tracked per channel, concurrent channels no longer take over
  each other's PTY or output, and a session that cannot start closes its channel
  with an error instead of hanging.

- **`scp` and `sftp` work over mesh SSH.** Both hung with no output and no
  error until you interrupted them. OpenSSH 9.0 and newer `scp` copies files
  over the SFTP protocol rather than the old rcp one, and the mesh SSH server
  had no handler for the `sftp` subsystem, so it never answered the request and
  the client waited forever. It now serves the subsystem using the host's
  sftp-server, picking up the path and flags from the host's own sshd config.
  On a host with no sftp-server installed the client is told so straight away
  instead of hanging, and the daemon log names the package to install.
  Interactive `ssh` was unaffected.

- **`ray firewall ssh allow` now tells you when the SSH server is off.** The
  rule was saved and reported as if it had taken effect, but with the server off
  a connection falls through to the host's own sshd and asks for a password,
  which looks like the rule was ignored rather than never applied. Both `allow`
  and `ssh show` now say the rules are inactive and point at
  `ray firewall ssh on`.

- **A saved network no longer stays dead until you restart the daemon.** A
  network that failed to connect at startup stayed in your config but was never
  restored: peers on it were unreachable and their packets were dropped as
  belonging to an unknown network, while the node otherwise looked healthy. The
  daemon now re-checks every minute that each saved network is actually
  connected and restarts the ones that aren't, and a peer sending traffic for a
  network in that state triggers the retry immediately instead of waiting for
  the next check. This covers coordinator networks too, which previously got one
  attempt at startup and no retry at all. `ray status` spells out what the
  `inactive` marker means (saved, not connected, peers unreachable, being
  retried) instead of leaving it as a one-word footnote, and the daemon log
  records why a restore stopped rather than ending it silently.

- **The Android app no longer crashes when Android restarts it in the
  background.** After the system killed the app to reclaim memory, it would
  restart the Rayfish service to put it back in standby (VPN off, files and mesh
  visibility still working). Android refuses that kind of background start unless
  a tunnel is up, and the refusal took the whole app down: a crash report, and a
  device that quietly dropped off the mesh instead of coming back. The refusal is
  now handled: the app stops cleanly and restores standby the next time you open
  it or turn the VPN on.

- **Android no longer leaves a VPN connected after a failed tunnel start.** When
  bringing the tunnel up failed partway (the mesh node had not started yet, say),
  the app fell back to standby and reported the tunnel off, but the VPN interface
  Android had already created stayed behind: the system kept showing a connected
  VPN, and the only way out was disconnecting it from Settings, which then left
  the app unable to start the tunnel again. Apps that refuse to run while a VPN
  is up (Android Auto) saw a VPN that no longer existed as far as the app was
  concerned. The tunnel handle is now released on every failure path, so the
  system VPN goes away with it, and a mesh node that fails to start no longer
  gets as far as asking Android for a VPN interface in the first place.

- **"Copy code" on the Android QR sheet confirms the copy.** The sheet draws in
  its own window on top of the screen that hosts the confirmation, so the
  "Copied" message was hidden behind it and the button looked dead. The button
  itself now says "Copied", or "Copy failed" if Android refuses the clipboard
  write instead of failing silently.

- **A node that reboots faster than its network comes up rejoins on its own.**
  The daemon starts as soon as the service manager says the network is ready,
  which on a hard reboot can be before DNS answers. Finding a saved network
  needs a DNS lookup, and that one failed lookup used to be final: the network
  showed as `·inactive·` in `ray status` and stayed that way, with peers still
  seeing the node online, until someone ran `ray restart` by hand. Restoring a
  network now retries with backoff until it lands.

- **Magic DNS comes up on its own when the host's DNS was down at boot.**
  rayfish refuses to take over `/etc/resolv.conf` while the host has no working
  upstream to forward to (taking it over would break all resolution). That
  verdict was permanent, so a node that booted before its DNS settled had no
  `.ray` name resolution until the next restart. It now keeps trying in the
  background and configures Magic DNS as soon as the host can resolve again.

- **Magic DNS works on hosts where systemd-resolved runs but nothing asks it.**
  Many cloud images (Vultr, some Hetzner and DigitalOcean builds) leave
  `systemd-resolved` enabled while `/etc/resolv.conf` still points straight at
  the provider's nameservers. rayfish handed `.ray` to resolved anyway, so
  `resolvectl query host.ray` answered while `ping host.ray` said "Name or
  service not known", and every name-based command silently failed. rayfish now
  checks that resolved is actually in the host's resolution path before using
  it, and takes over `/etc/resolv.conf` when it isn't.

- **`ray up` warns when the host firewall will swallow mesh SSH.** The embedded
  SSH server cannot bind port 22 next to a system sshd, so it listens on 30022
  and rewrites the port internally. A ufw or firewalld rule allowing "22/tcp"
  therefore does not cover it, and the connection hangs with no clue anywhere:
  ping works, the mesh is up, SSH just stops. rayfish now detects that case and
  prints the exact command to open it. It only ever reads your firewall.

- **Peers no longer show as `Idle` on one shared network while connected on
  another.** One connection carries every network two peers share, but it was
  only registered for the networks whose roster already listed the peer when its
  handshake arrived. A hello that landed mid-reconverge (after a restart, or a
  fresh join) left the link carrying a network the peer table didn't know about,
  which showed as `Idle` in `ray status` **and** silently dropped that network's
  inbound traffic until something re-dialed. Reconverge now repairs it.

- **A failed mesh SSH login says why.** Mesh SSH offers only identity-based
  auth, so a peer that wasn't authorized was refused with no explanation and the
  client fell through to a password prompt from the system sshd. Every
  authorization problem looked like a password or network problem. The server
  now sends the reason and the `ray firewall ssh allow` command that fixes it.

- **Reverting DNS no longer deletes `/etc/resolv.conf`.** If the backup was
  missing, the revert removed the file outright, taking the host's entire DNS
  with it over what should have been an undo of one line. It now edits our own
  entries out in place and leaves anything it didn't write alone.

- **File transfers no longer leave a copy of every file behind.** The blob store
  each transfer runs through was never cleaned up, so `blobs/` kept a copy of
  everything you had ever sent, and everything you had ever received sat there a
  second time next to the one in Downloads. Both ends now release their copy once
  the transfer is done, and the store reclaims the space.

- **Sending or receiving a large file no longer loads it entirely into memory.**
  Both ends streamed to disk in the middle but still buffered the whole file at
  the edges, so a big video could exhaust memory. Worst hit was the Android app,
  which the system would kill outright.

- **Sharing from the Android app no longer says "No peers online" when peers are
  right there.** The app runs the mesh on demand, so a link closes after a couple
  of idle minutes and the share picker, which only listed peers holding a live
  connection, went empty. It now lists every peer in your networks and marks each
  one connected, idle, or offline. Picking an idle peer wakes it first and the
  notification says so; if it does not answer, the files queue and deliver when it
  comes back, same as before.

- **Android: turning the VPN off no longer crashes the app.** If a DNS lookup was
  still in flight the moment the tunnel came down, the system resolver delivered
  its answer to the proxy's already-shut-down callback thread, and the resulting
  rejection landed on the main thread outside any of our code, killing the
  process. Teardown now cancels the outstanding lookups and drops any answer that
  still arrives. Most likely to be hit when switching the VPN off, when another
  VPN app takes the slot, or when bring-up fails.

- **Magic DNS no longer takes a host's DNS down with it.** When rayfish falls
  back to managing `/etc/resolv.conf` itself, it used to forward every non-`.ray`
  lookup to whatever nameserver the file happened to list, without checking that
  the nameserver answers. On a machine whose `resolv.conf` is rendered by another
  program (NetworkManager, most often) that entry can name a server that no
  longer replies, and the result was a box with no DNS at all: ordinary names
  stopped resolving, and `ray join` failed with `Service 'pkarr' failed` because
  the daemon could not look up the discovery server either. Rayfish now checks
  each nameserver before trusting it, keeps a working one listed in
  `resolv.conf` after its own so the host still resolves names if the daemon
  stops, and refuses to take the file over at all when nothing answers, telling
  you to set `dns_upstreams` rather than leaving you without DNS. A lookup that
  can't be forwarded now fails immediately instead of hanging until the client
  gives up.

- **Failed lookups say what actually went wrong.** `ray join` reported every
  discovery failure as `failed to resolve network record: failed to resolve
  network record: Service 'pkarr' failed`, which repeated itself and named
  neither the cause nor the server it tried. It now names the discovery server
  and keeps the underlying reason, so an unreachable server, a DNS failure, and
  a network that was never published are told apart. A lookup also gives up
  after 15 seconds instead of potentially hanging forever.

- **Firewall rules now match the real ports of every packet.** An IPv4 packet
  claiming a header shorter than 20 bytes was still evaluated, with its "ports"
  and TCP flags read from bytes inside the IP header, so a peer could pick which
  rule such a packet appeared to match. These packets are now dropped as
  malformed, which is what every OS does with them on receive anyway.

- **Android app reports the right version.** The APK version was pinned to 0.1.4
  and no longer tracked releases, so the manifest, the version shown in the app
  and the crash-report release tag were all wrong. It now comes from the crate
  version.

### Performance

- **Mesh SSH commands start faster.** The sockets carrying SSH left Nagle on, so
  every small request/response exchange waited on the Nagle/delayed-ACK standoff
  instead of going out at once. Over a 34 ms link, opening a session channel on
  an established connection cost 117 ms, roughly 3.4 round trips where 1-2 is
  the floor. Ansible, which opens a channel per task, paid that on every one.
  Forwarded connections in both directions and the local `ray gui` server got
  the same treatment.

- **Cheaper per-packet receive.** Every datagram arriving from a peer re-resolved
  the TUN writer through two atomic reference-count operations. Readers now keep
  a cached view that only refreshes when the writer actually changes (a VPN
  toggle), taking that step from ~11 ns to ~1 ns per packet.

## [0.2.1] - 2026-07-24

### Added

- **Exit nodes.** A node can offer itself as an internet gateway for a network so
  other members route all their non-mesh traffic through it (like a Tailscale exit
  node). On the gateway: `ray exit-node allow <net> <peer|*>`
  permits peers (and turns on kernel forwarding + NAT on `ray up`);
  `ray exit-node disallow` revokes. On a client: `ray exit-node use <net> <peer>`
  routes all internet-bound traffic out through that peer, `ray exit-node none`
  restores direct egress. Availability is advertised in the signed roster, so
  `ray status` flags exit-capable peers, marks the one actually carrying your
  traffic, shows when this node is itself offering an exit, and
  `ray exit-node status` lists the lot.
  Full-stack IPv4 + IPv6. Connections that reach the client from outside the
  tunnel keep answering out the interface they arrived on, including ones already
  open when the tunnel comes up, so a headless host stays reachable on its public
  IP and the SSH session you turn the tunnel on from survives it. Offering an
  exit node works on Linux (nftables), macOS and FreeBSD (pf); using one works on
  Linux (fwmark loop-prevention) and macOS (sockets pinned to the physical
  interface); the `allow` / advertise / `status` surface is cross-platform.
  Traffic routed through an exit node whose packets exceed what a single QUIC
  datagram can carry on the peer's path (common over a relayed link) now gets a
  path-MTU signal (ICMP "fragmentation needed" / "packet too big") back to the
  sender so it shrinks to fit, instead of being silently dropped. An
  exit node is strictly an *internet* gateway: it forwards to
  globally-routable addresses only, so permitting a peer to route out through you
  never also hands it your private LAN, your loopback, your cloud instance
  metadata service, or services on the gateway host itself.
  Backward compatible on the wire: peers on the previous release stay connected,
  they just cannot offer or discover exit nodes until they update (an old
  coordinator ignores the exit-node advertisement, so offers on its networks do
  not propagate until it runs the new version). From this release on, a peer that
  receives a control message it cannot decode tells the sender, so a version
  mismatch shows up in the sender's log instead of features failing silently.

- **Android: disabling Rayfish no longer takes the phone offline.** Turning the VPN
  off (in the app, or because another VPN app took the slot) now drops the tunnel
  and releases the VPN slot but keeps Rayfish's control plane connected, so files
  still arrive and still send and the phone stays visible in the mesh. Android only
  allows one VPN at a time, so this is what lets you run another VPN (Tailscale,
  say) alongside Rayfish. A new "Go fully offline when disabled" toggle in You
  (default off) is there for anyone who wants the old behavior back.
- **Android: accurate notifications for sent and received files.** Sending a file
  now shows a progress bar and only reports "Sent" once the recipient has actually
  pulled the bytes, not just once the offer went out (a manual accept on the other
  end can take a while, or never happen). Receiving a file, including an
  auto-accepted one from your own paired device, now posts its own progress and
  "Saved" notification instead of landing in Downloads silently. Both keep working
  in the background, including with the VPN off.
- **Android: a one-tap "Disable" on the VPN notification.** While the VPN is on, its
  persistent notification now carries a Disable action, so you can drop the tunnel
  and free the VPN slot from the notification shade (as Tailscale does) without
  opening the app. Under the default above, the control plane stays up, so files
  keep working after you disable.
- **The install script now lives in the repo** as `install.sh`, so the one command
  users are asked to pipe into a root shell can be read, reviewed, and tested like
  the rest of the code. CI lints it and installs the latest release with it on
  Linux (glibc and musl) and macOS on every change. rayfish.xyz serves a copy of
  this file, and its CI fails if the two drift apart.

- **`ray send` no longer blocks, and sending to an offline device just works.**
  The command returns as soon as the daemon has the file: if the peer is
  connected the offer goes out immediately, otherwise it is queued and delivered
  automatically the moment the device comes back online (sends survive a daemon
  restart). Queued sends show up in `ray files` and can be dropped with
  `ray files cancel <id>`. Previously `ray send` sat silent for as long as the
  dial took and failed outright if the peer was offline.
- **`ray send` takes multiple files.** `ray send <peer> <file> <file> ...` sends
  each one; a failure on one file doesn't stop the rest.

- **Android: the app now notices network changes.** Switching between Wi-Fi and
  mobile data (or roaming access points) used to leave the app on dead sockets:
  Android does not let apps observe route changes natively, so the core never
  rebound and the device silently dropped off the mesh until the VPN was toggled
  by hand. The app now forwards Android's connectivity callbacks to the core,
  which rebinds and re-probes immediately.

- **On-demand mesh connections (near-zero idle battery).** A node connects to its
  peers at startup (so it knows immediately who is reachable), then closes any
  connection that sees no traffic in either direction for the idle timeout (default
  120s), returning to zero peer connections so it stops waking the radio for QUIC
  keepalives. The link re-forms on the next packet either side sends. Idle teardown
  coexists with older peers: a node only closes an idle link to a peer whose build
  also understands the idle close, so a peer on an earlier release is held open
  instead of flapped. On by default; turn it off with `ray config set on-demand off`
  (and `idle_timeout_secs` tunes the window).
- **`ray config` now covers the `auto-update` and `on-demand` toggles.** Both
  on/off daemon settings are settable through the standard config surface (e.g.
  `ray config set on-demand off`, `ray config set auto-update on`,
  `ray config unset on-demand`), and bare `ray config` lists their current value
  alongside relay/discovery-dns/dns-upstreams. `ray auto-update on|off` still works
  as a shorthand.
- **`ray status` shows peers as idle, active, or offline.** With on-demand
  connections a reachable peer usually has no live link, so status now renders three
  states (Tailscale-style): `active` (connected now), `idle` (a roster member with
  no current link, presumed reachable), and `offline` (only after an actual reach
  attempt failed). `ray ping <peer>` dials on demand and refreshes a peer's state.
- **Static musl Linux binaries.** Every release and nightly now also ships
  `ray-linux-{x86_64,aarch64}-musl`: fully static builds with no glibc dependency
  that run on any Linux, including musl distros (Alpine) and hosts with a glibc
  older than the gnu build floor. The installer picks them automatically when the
  glibc binary won't run on the host (and a musl asset exists for that version),
  and `ray update` on a musl-built daemon self-updates to the musl asset.

### Changed

- **`ray send` argument order flipped** to make room for multiple files: it is
  now `ray send <peer> <files...>` (was `ray send <file> <peer>`). The `--json`
  output of `ray files` is now an object with `pending` (inbound offers) and
  `queued` (outbound sends) arrays instead of a bare array.
- **Desktop TUN now runs on `tun-rs`.** Swapped the `tun` crate for `tun-rs` on
  Linux, macOS, and the other desktop targets (Android is unaffected, it uses the
  `VpnService` fd). Behavior is unchanged: same 1280 MTU, addresses and routes are
  still installed by our own netlink/`ifconfig` helpers. This is the groundwork for
  a later Linux GRO/GSO offload path that batches TUN writes.
- **FreeBSD improvements.** The logs will be stored in /var/log and the configs
  will be stored at /usr/local/etc.

### Fixed

- **IPv6 no longer dies after `ray down` + `ray up` (Linux).** Linux flushes an
  interface's global IPv6 addresses when its link goes down, and the overlay `/128`
  was only assigned when the TUN was created, so a standby cycle left the node
  reachable over IPv4 while every IPv6 peer silently got no answer (until the
  daemon was restarted). The address is now re-assigned on every activate.
- **No more ANSI color codes in syslog.** The daemon colors its console logs only
  when stdout is actually a terminal, so logs collected by systemd/journald (and
  any piped output) are plain text instead of escape-code soup.
- **`ray send` now works from Documents, Desktop, and other protected folders on
  macOS, and for files only your user can read.** The CLI used to hand the daemon
  a path and the daemon (running as root) did the read, which failed with
  `Operation not permitted` in TCC-protected folders (the daemon has no Full Disk
  Access, and root does not bypass TCC) and quietly meant the daemon would read
  anything root could. `ray send` now opens the file itself, with your own
  permissions, and passes the open file descriptor to the daemon over the IPC
  socket (SCM_RIGHTS), so the daemon never touches a path on your behalf. An
  updated CLI still falls back to the old path-based request when talking to a
  daemon that predates this.

- **`ray send` now works with relative paths.** The path was resolved by the
  daemon, whose working directory is not the caller's, so `ray send ./file peer`
  failed with `No such file or directory` even though the file was right there.
  The CLI now resolves the path against your shell's working directory before
  handing it to the daemon, and reports a missing file immediately.

- **`curl -fsSL https://rayfish.xyz/install.sh | sh` works again.** The installer
  detected the host OS inside a command substitution, which runs in a subshell, so
  the value was lost in the caller and the script aborted with `OS: parameter not
  set` on every Linux and macOS host. Reported in #95, fixed by @nemanjaglumac in
  #97.

- **The installer no longer asks for `sudo` when it doesn't need it.** Pointing
  `INSTALL_DIR` at a path that didn't exist yet (`~/.local/bin`, typically) was
  treated as "not writable", so the install escalated and left a root-owned
  directory in the user's home. It now tests the nearest existing parent.

- **The installer refuses to install a binary it can't verify.** A missing `.sha256`
  sidecar silently skipped checksum verification. Every release publishes one, so a
  missing sidecar now aborts the install (`RAY_SKIP_VERIFY=1` overrides).

- **`ray mdns off` (and the other config-writing commands) now take effect on
  non-Linux hosts.** `ray mdns`, `ray auto-update`, `ray config set|unset`, and
  `ray files download-dir|download-user` wrote `settings.toml` from the CLI
  process. On Linux the config dir is a fixed `/etc/rayfish`, so this was fine, but
  on macOS/FreeBSD it is derived from the process environment: a CLI running under
  a different `HOME` than the daemon service wrote a `settings.toml` the daemon
  never read, so the setting silently reverted on restart. These commands now route
  through the daemon, which writes (and reads) its own config dir. They now require
  the daemon to be running.

- **Desktop data plane no longer wedges after an on-demand dial.** The desktop TUN
  read grew the packet pool before its `await` and truncated after, so when
  `run_mesh` cancelled the read (which it does the moment a lazy dial completes) the
  pool kept stray bytes. Every subsequent packet was then read at the wrong offset
  and parsed as garbage, silently killing all forwarding and Magic DNS until a
  restart. The read is now cancel-safe (reads into an owned buffer, commits to the
  pool only after the read returns).

- **Android: disabling the VPN now fully tears the tunnel down.** Turning the
  tunnel off dropped the mesh connection but left the VPN interface up (the key
  icon stayed and the `tun` device lingered), because the offline path closed the
  endpoint without releasing the tunnel fd. Disable now detaches the data plane
  first, so both the interface and the control plane go down and the device stops
  using the radio.

## [0.2.0] - 2026-07-08

### Changed

- **`ray status` flags peers on an incompatible mesh version.** A peer running a
  mismatched mesh protocol can't connect (the version-gated ALPN rejects it) and
  used to look like any other offline peer. Such a peer is now shown as
  `incompatible` with a `ray update` nudge, instead of plain `offline`, so it is
  clear the peer just needs updating. (Connected peers are same-version by
  definition, so this only ever applies to unreachable ones.)
- **`ray status` groups your paired devices under their user.** Devices that
  share a user identity (multi-device pairing) now nest under a parent row for
  that user showing a `N devices, M online` rollup, instead of listing flat with
  a `(user …)` tag. Standalone members are unchanged. The device columns stay
  aligned across the tree.
- **One mesh connection per peer, not per network**: peers now hold a single
  QUIC connection per device identity that carries traffic for every network they
  share, instead of one connection per shared network. A host you share two
  networks with is one connection with one round-trip estimate, so `ray status`
  and `ray ping` report the **same** RTT for it everywhere (previously each could
  read a different, sometimes-stale, per-network connection). Networks are now a
  membership/policy layer decoupled from the transport. **This is a breaking
  mesh-protocol change** — every peer must be on the new version to connect (older
  peers are cleanly severed by the protocol-version gate; run `ray update`). A
  peer kicked or removed from one shared network stays reachable on the others.
- **`ray connect` links are now symmetric**: when a direct 2-peer connection is
  approved, both peers become coordinators of the auto-created network (the
  requester is granted the network key on admission). Either side can now manage
  the link (rename, re-invite, keep it alive) instead of only the peer who
  approved it.

### Fixed

- **A flapping connection no longer evicts a valid member from the network.** A
  coordinator treated any graceful close (a `ray leave` *or* a kick) as a
  departure, so when a peer closed a link with the *kick* code (it had pruned what
  it thought was a stale roster entry, e.g. while a connection flapped), the
  coordinator wrongly dropped that member from the signed roster and republished
  without it. On a closed network the member then had to be re-admitted with `ray
  accept`, and an unstable link could repeat this indefinitely. Membership is now
  decided only by the signed record: a connection close never evicts a member and
  never makes one leave. A `ray kick` is delivered as an explicit, network-scoped
  message to the kicked member, which confirms it against the signed record and
  leaves that network (only that one) when the record confirms the removal, so a
  stale or spurious close can't evict anyone.
- **The mesh no longer tries to reach peers over their own overlay IP.** A node's
  rayfish mesh address (`100.64.0.0/10` or `200::/7`), bound on the TUN device,
  could leak into the transport addresses it advertised, so peers tried to reach
  it *through the tunnel it carries* — a self-looping path that flapped open and
  closed and could cascade into the eviction above. Those overlay ranges are now
  stripped from the addresses iroh publishes, so peers only dial real underlay
  addresses and relays.
- **`ray status` no longer lists a peer's primary device twice.** Viewed from
  another node, a user whose primary device was itself a member showed up both as
  a flat row and again as a separate group header for the same identity. The
  primary's own row (with its address and RTT) now anchors the group, and the
  paired devices nest beneath it.
- **Unpairing a device from the device itself now revokes it on the primary.** A
  secondary that unpaired itself only tore down locally; its primary kept it in
  the roster with no nullifier written, so it lingered as an offline member until
  you ran `ray unpair` on the primary. The device now asks its primary to write
  the authoritative nullifier as it leaves (best-effort, while the link is still
  up). If the device is offline from its primary at that moment, `ray unpair
  <device>` on the primary is still the way to revoke it.
- **Android no longer downgrades public DNS to cleartext.** While the VPN was up,
  non-`.ray` lookups were forwarded as plaintext UDP on port 53 to the network's
  IPv4 resolvers, ignoring any Private DNS (DoT/DoH) the device had configured.
  Rayfish now runs a small loopback proxy that forwards those lookups through the
  Android platform resolver (`DnsResolver.rawQuery`), so they honor the system
  Private DNS setting. The app is also excluded from its own tunnel so its
  sockets use the real underlying network. Devices below Android 10 (no
  `DnsResolver`) fall back to the previous plaintext behavior.
- **A reconnecting peer shows the current roster within seconds, not up to a
  minute.** After a restart a node connected to its coordinator almost instantly
  but its own `ray status` could sit on a stale roster (peers missing or shown
  offline) for ~60-90s, because it only learned the live membership from a DHT
  lookup that can serve a stale record right after boot, plus a 60s poll. A
  coordinator now hands a reconnecting member its current network-key-signed
  record directly over the mesh, so the member converges to the live roster in
  about a second. The record is still signature-verified against the network key,
  so the trust model is unchanged.
- **Leaving one network no longer disconnects you from the others you share
  with the same peer.** With one connection per peer now carrying every shared
  network, `ray leave <net>` used to tear down the whole link, cutting the peer on
  networks you never left, and if that peer coordinated one of them it could even
  drop you from its roster. Departure is now signalled in-band and scoped to the
  single network, so the rest stay up.
- **A co-coordinator renaming itself now reaches the other coordinators.**
  On a network with more than one coordinator (via `ray admin add` or a `ray
  connect` link), when one coordinator changed its own hostname the other
  coordinators never learned it: their `ray status` roster and `*.ray` DNS kept
  showing the old name. The rename now propagates to peer coordinators
  immediately, so every node converges on the new name.
- **QR scanner preview no longer appears sideways** when pairing a device on
  Android: the scanner is now pinned to portrait so the camera preview stays
  upright.

### Added

- **Desktop GUI**: `ray gui` now opens a local browser control panel with guided
  forms for status, networks, invites, firewall, files, devices, settings, and
  service actions, plus an advanced command box that runs any normal `ray`
  subcommand through the same CLI engine.
- **Unpair this device (Android)**: a paired phone can now unpair itself from the
  You screen. It leaves every network it joined, deletes its pairing certificate,
  and other peers disconnect from it right away. Re-pair from your primary device
  to rejoin. (This is the device-side counterpart to running `ray unpair` on your
  primary.)
- **Share with Rayfish (Android)**: photos, videos, and any file can now be shared
  straight to a mesh peer from the Android system share sheet. Pick an online peer
  and the file is delivered in the background (a notification confirms it was sent),
  so you are never left waiting. Sharing several items at once is supported. Files
  sent to one of your **own** paired devices are auto-accepted there and saved to
  Downloads with no tap — this is on by default and can be turned off under
  "Auto-accept from my devices" in the You screen. (Own-device is determined from
  the device pairing certificate, so a file from someone else always asks first.)
- **Ephemeral peer auto-kick**: a per-network policy that automatically removes
  members which stay offline longer than a configured time, the same as
  `ray kick`. Set it with `ray ephemeral <net> <duration>` (`12h`, `7d`, `1w`;
  minimum 1 hour), turn it off with `ray ephemeral <net> off`, and read it with
  `ray ephemeral <net> show`. Off by default; the current TTL shows on the
  network's line in `ray status`. Only the coordinator enforces it, and only
  offline peers are pruned, so it applies to open and closed networks alike (a
  removed peer can simply re-join or re-request later).
- **`ray unpair <device>`**: revoke one of your paired devices, for example a
  lost or stolen laptop. Run it from your **primary** device (the one you paired
  the others from). Revocation is **per device**: unpairing adds just that
  device's key to each affected network's signed membership record, so every peer
  rejects its certificate the moment it reconverges. Your **other** devices are
  completely untouched (no fleet-wide certificate rotation, nothing to re-issue).
  The removed device is dropped from your networks, stops being treated as one of
  your own devices (no silent auto-admit, no own-device file auto-accept), and, if
  online and cooperative, is told to leave the mesh and delete its own certificate.
  **Re-authorize later** by simply re-pairing the device: that clears the
  revocation and issues a fresh certificate. List your paired devices first with
  `ray pair list` (`--json` supported). Note: revocation currently applies to the
  networks **you coordinate**; to retire a device from a network someone else
  runs, ask that network's coordinator to remove it too.
- **Consistent Android device name**: the phone now uses one device name across
  every network instead of a different random name per network. It is seeded from
  your device model on first run and can be changed in the You screen (the change
  applies to all your networks and to any you join later).
- **Android app exclusions and mesh IPv6 on the phone**: apps that break behind a
  VPN (Android Auto, Chromecast/Google Home, RCS messaging, GoPro, Sonos) now
  bypass the tunnel, so wireless Android Auto keeps working with Rayfish on. The
  Android tunnel also routes mesh IPv6 (the `200::/7` range), which previously did
  not work on mobile.
- **Android diagnostics**: the app now captures the mesh core's recent logs and
  reports lightweight health (networks, peers online, transport, and a WARN/ERROR
  count) to crash reporting automatically when the tunnel goes up or down and when
  the connection changes between wifi and cellular. A new "Send diagnostics" button
  in the You screen attaches the full recent log to a report so connection problems
  can be diagnosed. All of this respects the existing crash-reporting toggle; the
  toggle now reads "diagnostics". Diagnostic data (the log lines and recent errors)
  can include network addresses such as relay hosts and your device's public IP, so
  it is only sent while crash reporting is on.
- **Device ownership in `ray status`**: peer rows that are your own paired
  devices are now tagged `(your device)`, and a paired device belonging to
  another user is labelled `(user <id>)` (or shows that user's alias when you
  have set one) so it is clear which user each device belongs to. The `--json`
  output gains an `is_own_device` flag on each peer.
- **Opt-in automatic updates**: enable with `sudo ray install --auto-update` or
  `ray auto-update on`, and the daemon checks GitHub about every 6 hours for a
  newer **stable** release, then downloads, verifies (SHA-256), swaps the binary,
  and restarts itself onto the new version — no manual `sudo ray update`. Off by
  default; nightlies are never auto-installed. Applying an update restarts the
  daemon, which briefly drops the VPN (peers reconnect automatically), so it stays
  opt-in. A backoff guard means a bad release is retried at most once a day
  instead of looping. `ray status` shows when auto-update is on.
- **Auto-accept files from your own devices**: incoming file transfers from your
  own paired devices land automatically in your `~/Downloads`, with no manual
  `ray files accept`. Only offers whose sender is one of your own devices (same
  paired identity) on that network are accepted; files from anyone else still
  queue for review. This is now **on by default** (it is identity-checked, so it
  only ever accepts your own devices). Opt out for a network with
  `ray files auto-accept <net> off`, or when joining with
  `ray join <net> --no-auto-accept-files`.
- **Configurable auto-accept download location**: `ray files download-dir <path>`
  sends auto-accepted files to an absolute directory (owned by the dir's owner or
  `download-user`); `ray files download-user <user>` routes them to that user's
  `~/Downloads`, owned by them. With neither set, the operator's `~/Downloads` is
  used; if nothing resolves the offer stays queued rather than being written as
  root. `--clear` unsets; no argument shows the current value.
- **`ray alias <network> <key> <alias>`**: give a peer a friendly, node-local
  name. `ray alias <net> set <key> <name>` binds an alias to a user, where `key`
  is either an identity string (from `ray identityof`) or a currently-joined
  hostname. The alias then shows inline in `ray status` (as `host.net.ray
  [name]`) and seeds `ray apply`'s `aliases:` map, so a spec can reference the
  name without re-declaring it (the spec still wins on a name conflict).
  `ray alias <net> list` and `ray alias <net> rm <name>` manage the set. Aliases
  are local and display-only: they are never published to the network.
- **`ray kick <network> <peer>`**: coordinators can now remove a member from a
  closed network. Identify the peer by hostname, mesh IP, or short id. The member
  is dropped from the network's roster, and every node disconnects from it: the
  kicked peer is severed mesh-wide, not just from the coordinator. It cannot
  re-join the closed network without a fresh invite or approval (to bar it
  permanently, also revoke its invite or reusable key). Kicking is refused on open
  networks (where the peer could immediately re-join) and against another
  coordinator or yourself.
- **`ray firewall off` / `ray firewall on`**: a global switch to disable the
  userspace firewall on a device. `off` allows every mesh packet (rules and the
  secure default are bypassed; mesh membership still gates who can reach you, and
  spoofed source addresses are still dropped), for simple setups that don't want a
  second firewall layered on top of the host/kernel firewall. `on` restores
  enforcement. The disabled state is shown in `ray firewall show`.

### Changed

- **Own-device file receipt is on by default**: accepting files from your own
  paired devices (identity-checked, so never anyone else) no longer needs a flag.
  New joins get it automatically; opt out with `ray join --no-auto-accept-files`
  or `ray files auto-accept <net> off`. The old `ray join --auto-accept-files`
  flag is replaced by `--no-auto-accept-files`.
- **`ray firewall show` clarifies the firewall is separate from your host
  firewall**: the output now notes that this is a mesh firewall applied on top of
  your host/kernel firewall (both must allow a packet), so it is not forgotten
  when auditing an OS firewall. Enabling mesh SSH with `ray firewall ssh on` now
  reminds you to authorize a peer with `ray firewall ssh allow` when none is set
  yet (the server rejects all logins until a peer is on the allow list).
- **Bounded pending-join queue** — on a closed network, the coordinator's queue
  of join requests awaiting `ray accept` is now capped (oldest request evicted
  when full), so a peer churning fresh identities can no longer grow it without
  limit. Legitimate queues are far below the cap, so this is invisible in normal
  use.

### Performance

- **Drop-newest under datagram backpressure** — when a peer's QUIC datagram send
  buffer is momentarily full, the new packet is dropped at the application
  boundary instead of letting QUIC evict an older already-queued one (drop-newest
  beats drop-oldest for a VPN), and the QUIC transport is tuned for the one
  datagram stream per peer shape. Keeps the send path non-blocking with no
  cross-peer head-of-line blocking.
- **Faster reconnect on startup**: when a coordinator rejoins its networks it now
  dials all known members concurrently instead of one at a time, so restore no
  longer slows down with roster size or stalls on the first unreachable peer.
- **No boot stall when a member is offline**: joining or reconnecting to a network
  no longer waits to dial the whole roster before the network comes up. A single
  unreachable member (for example a stale, offline device still on the roster)
  used to block startup for the full per-peer connection timeout, tens of seconds,
  before any other peer connected. The network is now usable as soon as the
  coordinator link is up, and the remaining peers connect concurrently in the
  background. This was most visible on the Android app as a long delay before
  peers showed online.

### Fixed

- **An unpaired device now removes itself even if it missed the live signal**: a
  device no longer relies only on the best-effort "you were unpaired" message. When
  it reconverges the signed membership record (on startup, reconnect, or the
  periodic refresh) and finds its own certificate on the deny-list, it deletes the
  certificate and leaves every network on its own. On Android this also stops the
  app from still showing the device as paired after the fact.
- **Peers now disconnect from an unpaired device right away**: after `ray unpair`
  (or a device unpairing itself), other peers could stay connected to it for a
  while. The unpaired device now tears itself out of the mesh (leaves its networks)
  as soon as it learns it was unpaired, and coordinators/members drop a revoked
  device the moment they see the updated deny-list, instead of waiting up to a
  minute for the next roster refresh.
- **Re-pairing a previously-unpaired device no longer flaps**: after unpairing and
  then re-pairing the same device, it could rapidly connect and drop over and over
  (its old key was still on your deny-list, so your primary kept rejecting the
  fresh certificate). Re-pairing now clears the device from the deny-list, so it
  reconnects cleanly and stays connected.
- **`ray status` no longer flashes "no active networks" right after a daemon
  (re)start**: the daemon began answering commands a moment before it finished
  restoring your saved networks, so a `ray status` in that window (common right
  after `ray restart` or an update) wrongly reported no networks even though they
  were intact on disk. Coordinator networks are now registered before the daemon
  accepts commands, so they show up immediately; connecting to peers still happens
  in the background.
- **QR scanner no longer opens sideways (including on foldables)**: the
  pairing/join camera scanner followed the rotation sensor and came up in
  landscape. Locking it to the launch orientation was not enough on foldables
  (Galaxy Z Fold), which report landscape at launch, so the scanner is now pinned
  to portrait outright.
- **"Send diagnostics" (Android) now reliably delivers each report**: repeat
  sends folded into a single report and the send was fire-and-forget, so a tap
  could look like it did nothing. Each report is now delivered before the "sent"
  confirmation and recorded separately.
- **Pairing no longer hangs forever when the primary is unreachable**: scanning a
  pairing code dialed the primary device with no timeout, so if it could not be
  reached (offline, no open pairing session, or an unreachable network path) the
  pairing call hung indefinitely with no feedback. It now fails within 20 seconds
  with a clear message telling you to check that the primary is online and that
  you opened pairing on it.
- **`ray status` peer traffic counters now line up**: the per-peer up/down
  columns were packed into a single field, so the `↓` counter drifted from row to
  row and the block did not read as a table. Up and down are now their own
  right-aligned columns, so the arrows and digits line up down the list.
- **`ray firewall add --peer` now accepts any peer identifier**: previously it
  only matched a short id / endpoint-id prefix, so the natural things to type
  (`--peer alice`, `--peer alice.homenet.ray`, `--peer 100.x.y.z`) failed with
  "unknown peer". It now resolves a hostname, mesh IPv4/IPv6, short id, full
  endpoint id, or a paired user identity, the same way `ray ping`, `ray send`,
  and `ray firewall ssh allow` already do. It also fixes a case where an
  **inbound** rule scoped to a paired (multi-device) peer never matched: the rule
  is now keyed on the peer's user identity, so `allow in ... --peer alice` covers
  every one of that user's devices (an outbound rule stays scoped to the named
  device).
- **Member network vanished when the coordinator was offline at startup**: a
  member (non-coordinator) whose daemon restarted while its coordinator was
  unreachable would silently drop the network from its running state. `ray
  status` showed "no active networks" and the node rejected inbound mesh
  connections, and it stayed that way until it happened to restart again while
  the coordinator was online (its config was never lost). Restore now registers
  the network immediately from the verified group blob it already holds, whether
  or not the coordinator answers, and hands off to the reconnect loop to dial the
  coordinator back with backoff. The network stays visible in `ray status`
  (peers show offline) and reconnects on its own when the coordinator returns. As
  a side effect, a network no longer takes ~30s to appear in `ray status` after a
  member restart.
- **Mesh SSH host-key mismatch**: enabling `ray firewall ssh on` no longer makes
  `ssh <host>.ray` fail with a "REMOTE HOST IDENTIFICATION HAS CHANGED" warning.
  The embedded SSH server now presents the machine's existing OpenSSH ed25519
  host key (discovered via `sshd -T`) instead of a separate generated key, so
  clients that already trust the host keep matching the fingerprint pinned in
  their `known_hosts`. Hosts without a usable OpenSSH key fall back to a
  generated key as before.

## [0.1.4]

### Added

- **Mesh SSH (`ray firewall ssh`)**: Tailscale-style SSH with no SSH keys to
  manage. `ray firewall ssh on` runs an embedded SSH server on this node's mesh
  IPs (port 22); `ray firewall ssh allow <network> <peer>` authorizes a peer
  (hostname, mesh IP, short id, or `*` for any peer on the network) to log in.
  Connect with a stock client: `ssh user@host.ray`. The connecting peer is
  identified by its mesh identity (already proven by the encrypted mesh link), so
  there are no `authorized_keys` to distribute. Each grant restricts which local
  unix users the peer may log in as: `ray firewall ssh allow <net> <peer>` permits
  any **non-root** user by default, `--user alice,deploy` limits it to named
  accounts, and `--user '*'` permits any user including root. The check is by uid,
  so a uid-0 account under any name is blocked unless root is explicitly granted.
  `ray firewall ssh deny` revokes a peer; `ray firewall ssh show` lists state and
  per-network allow lists with their permitted users. As a security prerequisite,
  inbound mesh packets whose source IP is not the sending peer's assigned mesh
  address are now dropped (ingress anti-spoofing), so no peer can forge another's
  mesh IP.
- **Aliases and groups in `ray apply`**: a spec can now define optional
  top-level `aliases:` (a friendly name to a user's identity string) and
  `groups:` (a name to a list of aliases and/or hostnames), then reference them
  as firewall subjects or peers instead of listing every hostname. An alias
  names a person and expands to all of that person's currently-joined devices;
  a group expands to the union of its members. Expansion happens client-side at
  apply time, so the published rules are plain per-host suggestions. Aliases
  resolve only for members that have already joined (a `note:` is printed and
  the rule skipped until they do); literal hostnames still work before a host
  joins. `ray apply --dry-run` shows the fully expanded result.
- **`ray identityof <net> <host>`**: print a host's identity string (the value
  to paste into a spec's `aliases:`). Resolves to the user identity if the
  device is paired, else the device's transport identity. `--json` supported.

### Fixed

- **Accepted firewall suggestions no longer pile up duplicates.** Any change to a
  network's signed blob (a join, a rename, a new reusable key) re-materialized the
  whole suggested-firewall set and re-queued it for review, even the rules this
  node had already accepted. Accepting one of those repeats via the picker then
  appended a second identical rule. Already-installed suggestions are now kept out
  of the pending queue, and the picker merges by selector (newest wins), so a
  re-suggested rule replaces its predecessor instead of stacking.
- **`ray update` no longer bricks the system service.** After swapping its own
  binary, `ray update` rewrote the service unit using the path of the running
  executable, which Linux reports with a trailing `" (deleted)"` once the old
  binary is unlinked. The unit ended up as `ExecStart=/usr/local/bin/ray (deleted)
  daemon`, so the daemon crash-looped with `unrecognized subcommand '(deleted)'`
  and the node went offline until a manual reinstall. The path is now sanitized,
  making remote self-update safe.

## [0.1.3]

### Added

- **Custom relay, discovery, and DNS-upstream servers (`ray config`)**: override
  the default iroh relay and discovery servers, or the upstream resolvers used for
  non-`.ray` queries, with `ray config set relay|discovery-dns|dns-upstreams
  <value>`. Values are a comma list of presets (`rayfish`/`n0`), URLs, or IPv4s;
  the default augments the n0 defaults, `--replace` swaps them out, and `n0`/empty
  resets. `ray config get`/`unset` read and clear overrides. Applied on
  `sudo ray restart`.
- **`ray ping <peer>`**: active mesh diagnostics: sends live echo probes to a
  peer (by hostname, mesh IP, or short id) and reports per-probe round-trip
  latency, packet loss, and whether the path is direct or relayed. `-c/--count`
  and `-i/--interval` tune the probe run; `--json` emits the per-probe array.
  Unlike `ray status` (a passive snapshot), this verifies the round-trip works
  end to end.
- **`ray netcheck`**: local network diagnostics: bound UDP port (and whether
  it is the fixed forwardable port or an ephemeral fallback), home relay and its
  latency, public IPv4/IPv6 addresses, and whether UDP is working. `--json`
  supported.
- **Release notes on `ray update`**: before swapping the binary (and in
  `ray update --check` when behind), print what the update brings: the stable
  channel walks every release in `(current, latest]` newest-first, while
  `--nightly`/`--version` show the resolved release's notes. Best-effort, so a
  fetch failure never blocks the update.
- **Standby control plane (`ray up`/`down`)**: `ray down` now takes only the
  data plane offline (TUN, routes, Magic DNS, inbound forward gate) while staying
  connected to peers, so the node keeps receiving roster/blob/firewall updates and
  `ray up` is near-instant with no re-dial. `sudo ray start`/`stop` remain the
  fully-offline switch.
- **Fail-fast firewall REJECT mode**: `ray firewall reject on|off` (opt-in,
  default off): a denied packet gets a TCP RST / ICMP-unreachable reply in both
  directions so the initiator fails immediately ("connection refused") instead of
  hanging. Off keeps the stealthy silent-drop posture.
- **`ray start` / `ray stop`** service commands to bring the whole daemon online
  or fully offline.
- **Comma-list firewall ports + short CLI aliases**: `--port`/`-P` takes a
  single port, a `start-end` range, or a comma list (`80,443`, `22,8000-9000`)
  expanded to one rule per item.
- **Control-plane abuse defense**: per-connection token-bucket rate limiting that
  closes sustained flooders, with a per-network debounced reconverge worker so a
  trigger burst coalesces into a single pkarr resolve + reconverge.

### Changed

- **Richer daemon log files**: the rolling daily logs (bundled by `ray report`)
  now capture `debug`-level detail for Rayfish itself while the console stays at
  `info`, so diagnostics like hostname propagation are traceable in a report
  without re-running with `RUST_LOG`. Dependency logs stay at `info`; `RUST_LOG`
  still overrides everything.
- **Additive firewall suggestions**: each suggested token becomes one allow/deny
  rule with no synthesized catch-all (allow-list relies on the node's own inbound
  default-deny; denies-only = blacklist). `ray status` ends with a `pending`
  summary of things awaiting the user.

### Fixed

- **`ray hostname` rename now reliably propagates.** A member's rename is kept as
  a durable pending intent and re-delivered to a coordinator on every reconnect
  and reconverge until the signed roster confirms it, so the new name reaches the
  coordinator and all peers instead of sticking only on the renamed node. The
  renamed node keeps showing its new name across reconverges rather than briefly
  reverting to the old one.
- **`ray status` no longer shows `?` for a live connection's path.** A connection
  that is up but whose path iroh hasn't marked "selected" yet (during holepunch or
  migration) now reports its actual `direct`/`relay`/`tor` path instead of `?`.
- **`ray status` no longer glues a network's `join <room-id>` onto the last peer
  row.** The room-id line now prints on its own line.
- Publish the contact record regardless of data-plane state, so `ray connect`
  resolves a peer that is on standby (`ray down`).

## [0.1.2]

### Changed

- **Magic DNS reworked to TUN interception**: `.ray` queries are intercepted in
  the TUN read loop and answered in-daemon via the magic IP `100.100.100.53`, so
  the resolver never binds the host's port 53. Non-`.ray` queries forward to the
  captured upstreams.
- **Direct-mode DNS takeover (Tailscale-style)**: on hosts without split-DNS,
  take over `/etc/resolv.conf` with an inotify re-assert loop that repairs it in
  ~ms when NetworkManager/dhclient overwrites it, plus a `dns=none` NM drop-in so
  NM stops regenerating it. Both are marker-guarded and crash-safe (panic hook +
  next-start cleanup restore the host's DNS).
- **Sharded, atomic per-network config**: globals in `settings.toml`, each
  network in `networks/<name>.toml`, all written via temp-file + atomic rename.
  Replaces the single `networks.toml` whose non-atomic rewrites raced and silently
  dropped networks; legacy files auto-migrate on first load.
- Retain only the 7 most recent daily log files.
- Authenticate GitHub API calls in `ray update` with a `gh` token (lifts the
  anonymous rate limit).

### Fixed

- Scope suggested firewall rules to non-joined networks correctly, and default a
  suggestion's peer to "any" so rules propagate instantly.
- Point systemd-resolved (`SetLinkDNS`) at the magic IP; fix the NetworkManager
  mode read on Linux.

## [0.1.1]

### Added

- **Direct connections (`ray connect`)**: link two peers with no shared room id
  or invite via a rotatable, published **contact id**. `ray connect <contact-id>`
  sends a friend request; `ray connections [approve <id>]` reviews and admits it,
  minting a 2-peer network with the requester pre-approved. `ray contact
  [id|rotate]` prints or rotates the contact key.
- **Reusable invite keys**: `ray invite <net> --reusable [--expires]` mints a
  multi-use, expiring key that rides the signed `GroupBlob`, for unattended
  fleets (`ray join <key> --hostname H --auto-accept-firewall`). Revocation
  propagates via the blob.
- **Cross-coordinator invite gossip**: single-use invites are gossiped
  (`InviteShare`/`InviteUsed`) so any coordinator can validate and burn a
  cross-minted invite; combined with dial-fallback across the published
  coordinator set, fresh joins survive any single coordinator being offline.
- **Self-update (`ray update`)**: update from GitHub releases with SHA-256
  verification and atomic binary swap; `--check`, `--list`, `--force`,
  `--nightly` (rolling pre-release), and `--version V` (pinned, downgrades
  allowed). `ray version` / `--version` print the compiled version + git SHA.
- **Stable listen port**: the shared endpoint binds a fixed UDP port (41383) so
  it survives restarts and can be manually port-forwarded for guaranteed direct
  reachability, falling back to an ephemeral port if the port is in use.
- **CLI polish**: ANSI-aligned tables, progress spinners, an interactive
  `ray firewall pending` picker, and a global `--json` flag for machine-readable
  output.
- **Per-node firewall auto-accept**: `ray join --auto-accept-firewall` /
  `ray firewall auto-accept <net> on|off` to auto-install suggested rules.
- **IPv4 collision handling**: per-member `collision_index` with `assign_ip`
  rotation, index-aware validation, duplicate-IP rejection, and a deterministic
  reconverge tiebreak.
- **Opt-in QR invites**: `ray invite --qr` prints a scannable code.

### Changed

- **Secure-by-default inbound firewall**: unsolicited inbound TCP/UDP is now
  denied by default (inbound ICMP allowed, outbound allowed), with a stateful
  conntrack letting return traffic pass. `ray firewall default allow|deny` flips
  the inbound default.
- **Removed `trusted` networks** in favor of per-device, per-network firewall
  auto-accept; coordinators suggest rules on any network and nodes consent
  per-node (auto-accept or manual `ray firewall accept`/`deny`).
- **`ray apply` is YAML-only** (previously YAML/TOML/JSON), with each network
  mapping directly to its firewall subjects.
- **Mesh ALPN is versioned as the protocol-compatibility gate**: peers on
  different mesh versions share no common ALPN and can't connect. `ray join`
  pre-checks the coordinator's signed mesh version and dials surface an
  incompatible-version hint suggesting `ray update`.
- Roster and firewall state reconverge from the network-key-signed pkarr record,
  not from peer control messages (which are payload-free triggers).

### Fixed

- **ICMP conntrack** is now echo-type-aware, closing an inbound leak where reply
  packets could be treated as solicited.
- macOS routing: assert the IPv4 `100.64.0.0/10` route on activate, and install
  a loopback self-route so you can ping your own `*.ray` IP.
- Flush control-protocol QUIC streams and the pairing device-cert response so
  messages always reach the peer before the connection drops.
- `AdminGrant` keys are self-authenticated against the network public key.

### Performance

- Zero-copy TUN read and datagram forwarding path, with Criterion microbenchmarks
  (`benches/forward.rs`) over the per-packet data path.

## [0.1.0]

First public release.

### Added

- **P2P mesh VPN** over [iroh](https://iroh.computer): peers connect by
  cryptographic identity (EndpointId), not IP. NAT traversal, hole-punching, and
  end-to-end encryption are handled by iroh, with encrypted relay fallback.
- **Dual-stack addressing** derived from identity: stable IPv4 in `100.64.0.0/10`
  (FNV-1a) and stable IPv6 in `200::/7` (blake3, 120-bit, never rotates).
- **Networks & access modes**: closed by default; `--open` for public networks.
  Closed networks admit via one-time **invite codes** (`ray invite`) or **live
  approval** (`ray requests` / `ray accept` / `ray deny`). The room id is a
  discovery key, never an admission credential.
- **Coordinator / membership model**: single signed `GroupBlob` per network
  published to a per-network pkarr record; gatekeeper admission, member roster,
  and `MemberApproved` broadcast so the coordinator need not be online for a
  member's later reconnects.
- **Co-coordinators**: `ray admin add` grants the network key over the
  authenticated mesh, enabling multiple machines to publish the signed blob.
- **Magic DNS**: reach peers at `name.network.ray` (A/AAAA/PTR/SOA), rebuilt
  from the roster on every membership change.
- **Per-device firewall**: directional, protocol-, port-, and network-scoped
  rules with a stateful conntrack; `firewall.toml`.
- **Trusted networks**: coordinators can suggest firewall rules that ride the
  signed blob; nodes auto-take (`--allow-trusted`) or queue them for manual
  `ray firewall accept` / `deny`.
- **Declarative provisioning**: `ray apply <spec>` reconciles trusted networks +
  suggested firewalls from a YAML/TOML/JSON spec, with `--prune`, `--dry-run`,
  `--invite-missing`, and `--example`.
- **Multi-device identity**: `ray pair` (ticket-based), plus encrypted
  backup/restore, including optional 1Password storage of the encrypted blob via
  the `op` CLI (`ray pair backup --1password` / `ray pair restore --1password`).
- **File sharing**: `ray send` / `ray files accept` over iroh-blobs.
- **mDNS local discovery** (`ray mdns on|off`, default on).
- **Service management**: `ray up`/`down`, `ray install`/`restart`/`uninstall`,
  and the Tailscale-style operator model (`ray set-operator`).
- **Audit log**: append-only peer connect/disconnect events at
  `~/.config/rayfish/audit.log`.
- **Diagnostics**: Prometheus metrics on `:9090`, rolling daily logs, and
  `ray report` to bundle logs + metrics + sanitized status.
- **Optional transports / export**: `--features tor` (Tor transport) and
  `--features otel` (OTLP span export).

[0.5.25]: https://github.com/rayfish/rayfish/releases/tag/v0.5.25
[0.5.24]: https://github.com/rayfish/rayfish/releases/tag/v0.5.24
[0.5.23]: https://github.com/rayfish/rayfish/releases/tag/v0.5.23
[0.5.22]: https://github.com/rayfish/rayfish/releases/tag/v0.5.22
[0.5.21]: https://github.com/rayfish/rayfish/releases/tag/v0.5.21
[0.5.20]: https://github.com/rayfish/rayfish/releases/tag/v0.5.20
[0.5.19]: https://github.com/rayfish/rayfish/releases/tag/v0.5.19
[0.5.18]: https://github.com/rayfish/rayfish/releases/tag/v0.5.18
[0.5.14]: https://github.com/rayfish/rayfish/compare/v0.5.13...v0.5.14
[0.5.13]: https://github.com/rayfish/rayfish/compare/v0.5.12...v0.5.13
[0.5.12]: https://github.com/rayfish/rayfish/compare/v0.5.11...v0.5.12
[0.5.11]: https://github.com/rayfish/rayfish/compare/v0.5.10...v0.5.11
[0.5.10]: https://github.com/rayfish/rayfish/compare/v0.5.9...v0.5.10
[0.5.9]: https://github.com/rayfish/rayfish/compare/v0.5.8...v0.5.9
[0.5.8]: https://github.com/rayfish/rayfish/compare/v0.5.7...v0.5.8
[0.5.7]: https://github.com/rayfish/rayfish/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/rayfish/rayfish/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/rayfish/rayfish/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/rayfish/rayfish/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/rayfish/rayfish/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/rayfish/rayfish/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/rayfish/rayfish/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/rayfish/rayfish/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/rayfish/rayfish/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/rayfish/rayfish/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/rayfish/rayfish/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rayfish/rayfish/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/rayfish/rayfish/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/rayfish/rayfish/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/rayfish/rayfish/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/rayfish/rayfish/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/rayfish/rayfish/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/rayfish/rayfish/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rayfish/rayfish/releases/tag/v0.1.0
