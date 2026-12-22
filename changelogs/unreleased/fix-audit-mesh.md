### Fixed

- `ray leave` on a paired device now removes that device from the network, not your primary device.

### Security

- A kicked member no longer gets its link back from a reconnect that was already pending.
- `ray invite revoke` on a single-use invite now also stops the other online coordinators from accepting the code.
