//! Linux-only check modules.

pub mod ebpf;
pub mod hardening;
pub mod memory;
pub mod pkg_integrity;
pub mod rootkit;

use std::sync::Arc;

use grabsec_core::CheckModule;

use crate::resources::Resources;

pub fn modules(res: &Arc<Resources>) -> Vec<Box<dyn CheckModule>> {
    vec![
        Box::new(rootkit::LinuxRootkit { res: res.clone() }),
        Box::new(ebpf::LinuxEbpf),
        Box::new(memory::LinuxMemory { res: res.clone() }),
        Box::new(hardening::LinuxHardening),
        Box::new(pkg_integrity::PkgIntegrity),
    ]
}
