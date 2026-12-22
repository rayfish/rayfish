### Fixed

- Mesh SSH commands keep `$` characters unchanged on hosts with systemd 258 or later.
- A mesh SSH command without a terminal runs in its own process group. `kill 0` in it no longer signals rayfish or other sessions, and a signal or disconnect reaches the whole command.
- Forwarded connections through mesh SSH (`-L`, `-D`, `-R`, unix sockets, agent) end when the SSH connection ends.
- Mesh SSH listeners and forwards no longer use a full CPU core when a connection cannot be accepted.
- On Windows, a client that resets its connection early no longer stops the SSH server or a reverse forward.
- On Windows, a mesh SSH command that does not read all of its input reports its own exit status instead of failing.
- Rootless mode no longer reports "userspace connection limit reached" after many short connections.

### Security

- A mesh SSH grant for a hostname no longer matches a peer whose identity only starts with that name. A rule written by hand with a short identity must now use the full identity.
