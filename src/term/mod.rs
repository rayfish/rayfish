//! Piped output carries no color codes unless `CLICOLOR_FORCE` asks for them,
//! and `--json` output never does.
//!
//! Terminal presentation helpers shared by the CLI: ANSI styling, column
//! layout, the interactive rule picker, and progress spinners. All are
//! dependency-light and honor `NO_COLOR` / `CLICOLOR_FORCE` (see [`style`]).

pub mod firewall;
pub mod layout;
pub mod picker;
pub mod progress;
pub mod style;
