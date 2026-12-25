//! Secret store location (W-05): Linux helpers today, Windows counterparts in
//! `windows::secrets`.

#[cfg(target_os = "linux")]
pub use crate::shim::sudo::{private_dir, read_secret, registered};
#[cfg(windows)]
pub use crate::windows::secrets::{private_dir, read_secret, registered};
