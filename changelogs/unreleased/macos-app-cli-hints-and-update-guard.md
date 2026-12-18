### Fixed

- The macOS app's bundled `ray` CLI now directs users to open Rayfish and connect instead of printing `sudo ray up` or managing a launchd service, and refuses `ray update` so it cannot overwrite the signed app bundle binary.
- CLI `sudo` hints now print a quoted absolute executable path whenever bare `sudo ray` would not resolve to the running binary (such as shell aliases or binaries outside standard `sudo` PATH directories).
