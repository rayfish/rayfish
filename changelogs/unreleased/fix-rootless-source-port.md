### Fixed

- Fixed new mesh TCP connections timing out for up to a few attempts after `ray rootless` restarts. Outgoing connections now start from a random source port, so they do not collide with connections that the other machine still holds from the previous process.
- Fixed peers being unreachable for up to half a minute after a node crashed or was killed and came back. The other machine kept the dead connection and turned away most new ones until it expired. It now accepts the new connection. Update the machines that stay up, not only the one that restarts.
- A restarted coordinator now brings its networks up at once instead of waiting until their discovery record is published again.
