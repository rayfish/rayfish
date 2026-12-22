### Fixed

- A coordinator that was offline for a long time publishes its network again when it is back online. Before, it stopped after 12 failed attempts until a restart or a roster change.

### Security

- A peer that accepts a request for the member list and never answers can no longer stop other members from applying a roster change, such as a kick.
- A coordinator that restarts no longer restores a member list older than the last one it published, which could bring back removed members.
- A peer can no longer break `ray files` with a very long reason for a declined file.
