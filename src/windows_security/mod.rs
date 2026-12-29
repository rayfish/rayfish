//! Every Windows identity and access decision goes through a SID or a security
//! descriptor built here, never through an account name.

mod descriptor;
pub mod identity;

pub(crate) use descriptor::*;
