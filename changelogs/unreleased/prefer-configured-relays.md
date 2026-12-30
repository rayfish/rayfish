### Changed

- Relays you set with `ray config set relay` are now used on their own. The default relays take over only while none of yours accepts a connection, and Rayfish keeps trying yours again. Before, both were in one pool and the one with the lowest latency won. `--replace` still turns the default relays off completely.

### Fixed

- When you have set a relay of your own, your device no longer stays on a default relay that is blocked on your network. Set your relay on every device: a device without it is still reached through the default relays.
