### Security

- A local user can no longer exhaust the daemon's file descriptors by attaching too many of them to a request.
- A connect request with an unusual hostname can no longer stop the daemon when you approve it. Invalid hostnames in requests are now ignored.
