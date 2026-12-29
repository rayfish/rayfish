//! A private invitation never joins anyone by itself: [`delivery`] offers it to
//! the recipient, and [`inbox`] only stores it until the recipient accepts.

pub(super) mod delivery;
pub(super) mod inbox;
