### Added

- Local network groups (folder-style organization) on this device: create, rename, delete, and list groups via `ray group`, assign or unassign networks (`ray group assign <network> <group>`, `ray group unassign <network>`, `ray create/join --group`), and browse collapsible folders across `ray status`, the web dashboard, Windows, macOS (window, menu bar, and firewall sidebar), iOS, and Android.
- Networks and groups now record a local `created_at` timestamp and sort by creation order by default across the CLI and all UIs.
