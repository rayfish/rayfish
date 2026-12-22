### Security

- macOS: a local user can no longer use the incoming files directory to take ownership of a system file.
- Android: a `rayfish://` link now asks you to confirm before it pairs this device or joins a network.
- Android: another app can no longer make Rayfish send its own private files to a peer.
- Android: crash reporting no longer sends file names or peer names with its log lines.
- iOS: a `rayfish://` link now asks you to confirm before it pairs this device or joins a network.

### Fixed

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
