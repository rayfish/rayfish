### Fixed

- `ray leave` on a paired device now removes that device from the network, not your primary device.

### Security

- A kicked member no longer gets its link back from a reconnect that was already pending.
- `ray invite revoke` on a single-use invite now also stops the other online coordinators from accepting the code.
- An invite bound to a hostname (`ray invite --hostname`) can now only be redeemed on the coordinator that created it, so another coordinator cannot admit its holder under a different name.
