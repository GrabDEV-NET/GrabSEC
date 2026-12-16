//! Portable check modules: they only use the `Platform` abstraction and
//! therefore run on every supported OS.

pub mod filescan;
pub mod hash_scan;
pub mod integrity;
pub mod network;
pub mod persistence;
pub mod process;
pub mod signing;
pub mod yara_scan;
