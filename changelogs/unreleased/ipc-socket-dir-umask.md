### Fixed

- Fixed the Linux and FreeBSD daemon's IPC directory (`/var/run/rayfish`) staying `0700` when the service runs under a hardened `UMask=0077`, which locked unprivileged `ray` commands and the configured operator out of the socket. The system directory is now always set to `0755` on start (and by `ray daemon --cleanup`); reachability is not an access-control layer, so restrict access with the operator grant instead.
