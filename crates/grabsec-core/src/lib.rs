//! # grabsec-core
//!
//! The platform-independent heart of GrabSEC:
//!
//! * [`finding`] – the data model of a single finding (severity, analysis
//!   type, category, explanation, evidence).
//! * [`module`] – the [`CheckModule`](module::CheckModule) trait every check
//!   implements. New checks are added by implementing this trait; the core
//!   never needs to change.
//! * [`platform`] – the [`Platform`](platform::Platform) trait that hides all
//!   OS-specific data collection (processes, sockets, persistence entries,
//!   privileges). Implementations live in `grabsec-platform`.
//! * [`engine`] – runs a selection of modules, isolates failures and builds
//!   a [`Report`](report::Report).
//! * [`suppress`] – suppression lists for reviewed false positives.
//! * [`output`] – human readable console output and machine readable JSON.
//!
//! GrabSEC is **read-only by design**: nothing in this crate (or in any
//! bundled module) deletes, quarantines or modifies anything on the host.

pub mod context;
pub mod engine;
pub mod finding;
pub mod fswalk;
pub mod module;
pub mod output;
pub mod platform;
pub mod report;
pub mod suppress;
pub mod util;

pub use context::{ScanConfig, ScanContext};
pub use engine::{Engine, ModuleSelection};
pub use finding::{AnalysisKind, Category, Finding, Severity};
pub use module::{CheckModule, ModuleOutput, ModuleStatus, PrivilegeNeed};
pub use platform::{
    Collected, FileSignature, HostInfo, OsFamily, PersistenceEntry, Platform, PlatformError, PrivilegeInfo,
    PrivilegeLevel, ProcessInfo, SignatureState, SocketInfo, SocketProto, SocketState,
};
pub use report::{ModuleRun, Report, Summary};
pub use suppress::{SuppressionList, SuppressionUse};

/// Version of the GrabSEC core, embedded in every report.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version of the JSON report schema. Bump on incompatible changes.
pub const REPORT_SCHEMA_VERSION: u32 = 1;
