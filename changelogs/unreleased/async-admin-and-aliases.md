### Added

- `ray admin <network> cancel <peer>` to cancel a queued admin grant before it is delivered.

### Changed

- `ray admin <network> add <peer>` now queues grants durably when the peer is not currently connected and delivers them asynchronously once a connection is established. `ray admin <network> list` shows member hostnames/aliases and marks queued grants as pending.
- Local aliases set with `ray alias` now resolve in `ray identityof`, `ray admin`, other network-scoped peer commands, and shell tab completion.

### Fixed

- Retried hostname renames (`drain_pending_rename`) now wait for the coordinator's stream reply before dropping a newly dialed connection so the rename is not cut off before the coordinator reads it.
