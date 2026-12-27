//! Secret store location (W-05): Unix helpers, Windows counterparts in
//! `windows::secrets`.

#[cfg(unix)]
pub use crate::shim::sudo::{private_dir, read_secret, registered};
#[cfg(windows)]
pub use crate::windows::secrets::{private_dir, read_secret, registered};
