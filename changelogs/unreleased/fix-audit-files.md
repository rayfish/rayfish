### Security

- A local user can no longer exhaust the daemon's file descriptors by attaching too many of them to a request.
- A connect request with an unusual hostname can no longer stop the daemon when you approve it. Invalid hostnames in requests are now ignored.
- One sender can no longer block incoming file offers for everybody else. A sender has a limit of waiting offers, unknown senders make way when the list is full, and a sender retries an offer that found no room.
- File offers with a name or type over 255 bytes are refused, so that they cannot break `ray files`.
