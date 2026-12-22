### Fixed

- `ray leave` on a paired device now removes that device from the network, not your primary device.
- Devices that join at the same moment with the same name now get different hostnames.
- `ray down` or a service stop during a slow `ray up` now waits for it, so DNS and listeners do not stay configured on standby.
- `ray admin <network> list` now works without root or operator rights.
- A managed machine whose hostname looks like the start of another machine's id is no longer reported as ambiguous.
- The daemon no longer spins on the CPU and floods its log when it cannot accept a local client, for example when it runs out of file descriptors.

### Security

- A kicked member no longer gets its link back from a reconnect that was already pending.
- `ray invite revoke` on a single-use invite now also stops the other online coordinators from accepting the code.
- An invite bound to a hostname (`ray invite --hostname`) can now only be redeemed on the coordinator that created it, so another coordinator cannot admit its holder under a different name.
- A stranger asking to join can no longer use its name to be approved in place of another device, or write terminal control codes into `ray requests` and `ray connect` lists.
- `ray admin add` now refuses a name that is one member's hostname and also another member's alias or id, so a renamed member cannot receive the network key in its place.
- A paired device can no longer claim its owner's identity in a mesh hello and receive traffic sent to the owner's address.
- `ray controller revoke` now removes the SSH access that controller granted. Grants applied before this version are removed once no controller remains.
- `ray report` and the logs in its bundle now show network keys in short form, so attaching it to a public issue does not hand out a way to join.
