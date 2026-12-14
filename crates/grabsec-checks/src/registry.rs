//! The module registry: the single place that knows all modules.

use std::sync::Arc;

use grabsec_core::CheckModule;

use crate::common::{hash_scan, integrity, network, persistence, process, yara_scan};
use crate::resources::Resources;

/// All modules available on this platform, in execution order.
pub fn all_modules(res: Arc<Resources>) -> Vec<Box<dyn CheckModule>> {
    let mut v: Vec<Box<dyn CheckModule>> = vec![
        // static analysis
        Box::new(hash_scan::HashScan { res: res.clone() }),
        Box::new(yara_scan::YaraScan { res: res.clone() }),
        Box::new(persistence::Persistence { res: res.clone() }),
        Box::new(integrity::IntegrityBaseline),
        // dynamic analysis
        Box::new(process::Processes { res: res.clone() }),
        Box::new(network::Network { res: res.clone() }),
    ];

    #[cfg(unix)]
    {
        use crate::unix::{accounts, ssh, suid};
        v.push(Box::new(ssh::SshConfig));
        v.push(Box::new(suid::Suid));
        v.push(Box::new(accounts::Accounts));
    }

    #[cfg(target_os = "linux")]
    v.extend(crate::linux::modules(&res));

    #[cfg(windows)]
    v.extend(crate::windows::modules());

    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    v.extend(crate::bsd::modules());

    let _ = &res;
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_ids_are_unique_and_kebab_case() {
        let mods = all_modules(Arc::new(Resources::builtin()));
        let mut ids: Vec<&str> = mods.iter().map(|m| m.id()).collect();
        for id in &ids {
            assert!(id.chars().all(|c| c.is_ascii_lowercase() || c == '-'), "{id}");
            assert!(!mods.iter().find(|m| m.id() == *id).unwrap().description().is_empty());
        }
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate module id");
    }
}
