//! BSD-only check modules.

pub mod hardening;
#[cfg(target_os = "freebsd")]
pub mod rootkit;

use std::collections::HashSet;

use grabsec_core::CheckModule;

/// PIDs the kernel lists but `ps` does not show (userland-hiding indicator).
///
/// Excluded: PID 0 (the kernel itself, `[kernel]`, which `ps -ax` omits),
/// our own PID, and PIDs above the highest one `ps` printed (started after
/// `ps` ran). `still_exists` re-checks each candidate against races.
pub fn ps_view_missing(
    listed: &HashSet<u32>,
    ps_pids: &HashSet<u32>,
    me: u32,
    still_exists: impl Fn(u32) -> bool,
) -> Vec<u32> {
    let ps_max = ps_pids.iter().copied().max().unwrap_or(0);
    let mut v: Vec<u32> = listed
        .difference(ps_pids)
        .copied()
        .filter(|p| *p != 0 && *p != me && *p <= ps_max && still_exists(*p))
        .collect();
    v.sort_unstable();
    v
}

pub fn modules() -> Vec<Box<dyn CheckModule>> {
    #[allow(unused_mut)]
    let mut v: Vec<Box<dyn CheckModule>> = vec![Box::new(hardening::BsdHardening)];
    #[cfg(target_os = "freebsd")]
    v.push(Box::new(rootkit::FreeBsdRootkit));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_view_ignores_kernel_self_and_late_pids() {
        let listed: HashSet<u32> = [0, 1, 50, 77, 99, 500].into();
        let ps: HashSet<u32> = [1, 50, 200].into();
        // 0 = kernel, 99 = ourselves, 500 > max(ps) -> started later, 77 hidden
        assert_eq!(ps_view_missing(&listed, &ps, 99, |_| true), vec![77]);
        // gone meanwhile -> not reported
        assert!(ps_view_missing(&listed, &ps, 99, |p| p != 77).is_empty());
    }
}
