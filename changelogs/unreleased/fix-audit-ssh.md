### Fixed

- Mesh SSH commands keep `$` characters unchanged on hosts with systemd 258 or later.
- A mesh SSH command without a terminal runs in its own process group. `kill 0` in it no longer signals rayfish or other sessions, and a signal or disconnect reaches the whole command.
