### Security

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
