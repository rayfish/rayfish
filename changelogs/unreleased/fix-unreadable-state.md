### Fixed

- A disk error while the daemon reads its identity key, a saved network, its invites or its SSH host key no longer makes it replace the file with a new one. It now reports the error and keeps the file.
