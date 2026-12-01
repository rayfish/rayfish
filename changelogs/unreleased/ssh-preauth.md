### Added

- `ray ssh allow '*' <peer>` (and `ray ssh deny '*' <peer>`) to authorize mesh SSH across all shared networks, including before any network is joined.
- `ray ssh allow <network> <identity>` now accepts a full peer identity before that peer has joined the network.
