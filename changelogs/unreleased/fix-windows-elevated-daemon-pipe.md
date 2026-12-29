### Fixed

- Windows: running `ray daemon` directly from an elevated Administrator terminal now succeeds instead of failing with `os error 1307` (`ERROR_INVALID_OWNER`) when creating the `O:SY` protected IPC named pipe.
