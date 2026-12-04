### Changed

- Linux: TCP over the mesh now uses BBR congestion control by default, on mesh routes only. On a link with 1% packet loss, downloads ran 8 to 16 times faster (81-84 Mbit/s instead of 5-10 on a 100 Mbit/s link). Existing installs switch too; run `ray config set tcp-congestion system` to keep the system default.
