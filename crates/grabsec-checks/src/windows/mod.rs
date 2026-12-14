//! Windows-specific check modules.
//!
//! * `windows-rootkit`   – cross-view hidden process detection (dynamic)
//! * `windows-memory`    – RWX private memory / code injection indicators (dynamic)
//! * `windows-hardening` – security-relevant registry configuration (static)

mod hardening;
mod memory;
mod rootkit;

use grabsec_core::CheckModule;

pub fn modules() -> Vec<Box<dyn CheckModule>> {
    vec![Box::new(rootkit::WindowsRootkit), Box::new(memory::WindowsMemory), Box::new(hardening::WindowsHardening)]
}
