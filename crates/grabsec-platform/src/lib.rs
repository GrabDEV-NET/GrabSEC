//! # grabsec-platform
//!
//! Read-only, OS-specific implementations of
//! [`grabsec_core::Platform`]. Exactly one implementation is compiled in,
//! selected with `cfg(target_os = …)`:
//!
//! | module      | targets                                   |
//! |-------------|-------------------------------------------|
//! | `linux`     | Linux (procfs, sysfs, netlink sock_diag)  |
//! | `windows`   | Windows (Win32: ToolHelp, IP Helper, Registry) |
//! | `bsd`       | FreeBSD, OpenBSD, NetBSD, DragonFly       |
//! | `fallback`  | everything else (e.g. macOS): generic Unix only |
//!
//! OS-specific primitives that only make sense on one platform (netlink,
//! registry, sysctl) are exposed from the respective module so that
//! OS-specific check modules can use them for cross-view comparisons.

pub mod parsers;
pub mod parsers_bsd;
pub mod parsers_kernel;
pub mod parsers_windows;
pub mod priority;

#[cfg(unix)]
pub mod unix;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(windows)]
pub mod windows;

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
pub mod bsd;

#[cfg(not(any(
    target_os = "linux",
    windows,
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
pub mod fallback;

use grabsec_core::Platform;

/// The platform implementation for the OS this binary was compiled for.
pub fn current() -> Box<dyn Platform> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxPlatform)
    }
    #[cfg(windows)]
    {
        Box::new(windows::WindowsPlatform::new())
    }
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
        Box::new(bsd::BsdPlatform)
    }
    #[cfg(not(any(
        target_os = "linux",
        windows,
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        Box::new(fallback::FallbackPlatform)
    }
}
