//! BSD-only check modules.

pub mod hardening;
#[cfg(target_os = "freebsd")]
pub mod rootkit;

use grabsec_core::CheckModule;

pub fn modules() -> Vec<Box<dyn CheckModule>> {
    #[allow(unused_mut)]
    let mut v: Vec<Box<dyn CheckModule>> = vec![Box::new(hardening::BsdHardening)];
    #[cfg(target_os = "freebsd")]
    v.push(Box::new(rootkit::FreeBsdRootkit));
    v
}
