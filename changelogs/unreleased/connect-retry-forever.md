### Changed

- `ray connect` no longer gives up after an hour. It keeps retrying every 30 minutes until the peer approves or denies the request, also when the peer is offline when you ask, and across daemon restarts. `ray connect list` shows the requests you sent and what their last attempt ran into.

### Added

- `ray connect cancel <peer>` stops retrying a connect request you sent.
