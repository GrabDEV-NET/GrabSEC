//! # grabsec-checks
//!
//! All bundled check modules. Portable modules live in [`common`]; modules
//! that need OS-specific primitives are compiled per OS family (`cfg`).
//!
//! ## Adding a module
//! 1. Implement [`grabsec_core::CheckModule`] in a new file
//!    (portable: `common/`, OS-specific: `linux/`, `windows/`, `bsd/`).
//! 2. Register it in [`registry::all_modules`].
//!
//! Every module must be read-only and must explain each finding (`reason`).

pub mod common;
pub mod patterns;
pub mod registry;
pub mod resources;

#[cfg(unix)]
pub mod unix;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(windows)]
pub mod windows;

// BSD hardening logic is pure and tested everywhere; the module list is
// only registered on BSD targets.
pub mod bsd;

pub use registry::all_modules;
pub use resources::{ResourceOptions, Resources};
