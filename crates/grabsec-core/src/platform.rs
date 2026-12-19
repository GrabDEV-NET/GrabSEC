//! The platform abstraction layer.
//!
//! Everything that needs operating-system specific code to *collect* data is
//! behind the [`Platform`] trait. Check modules consume the normalised types
//! defined here and therefore stay portable. Implementations live in the
//! `grabsec-platform` crate (one `cfg`-gated module per OS family); tests use
//! mock implementations.
//!
//! Collection methods return [`Collected<T>`]: a possibly *partial* result
//! plus warnings. Missing privileges must never turn into a hard error – the
//! implementation returns what it could read and explains what it could not.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    Linux,
    Windows,
    /// FreeBSD, OpenBSD, NetBSD, DragonFly.
    Bsd,
    MacOs,
    Other,
}

impl OsFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            OsFamily::Linux => "linux",
            OsFamily::Windows => "windows",
            OsFamily::Bsd => "bsd",
            OsFamily::MacOs => "macos",
            OsFamily::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os_family: OsFamily,
    /// `std::env::consts::OS`, e.g. `linux`, `windows`, `freebsd`.
    pub os: String,
    pub arch: String,
    /// Kernel / OS release string if available.
    pub kernel: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivilegeLevel {
    /// Normal user. Many checks produce partial results only.
    Unprivileged,
    /// root / elevated Administrator.
    Elevated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeInfo {
    pub level: PrivilegeLevel,
    /// User name or uid the scan runs as.
    pub user: String,
    /// Extra explanation, e.g. "UAC: not elevated".
    pub detail: Option<String>,
}

impl PrivilegeInfo {
    pub fn is_elevated(&self) -> bool {
        self.level == PrivilegeLevel::Elevated
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    /// Short process name (comm / image name).
    pub name: String,
    /// Full path of the executable, if it could be resolved.
    pub exe: Option<PathBuf>,
    /// True if the backing executable was deleted from disk while running.
    pub exe_deleted: bool,
    /// Full command line, if readable.
    pub cmdline: Option<String>,
    /// Owner uid (Unix) – None on Windows or if unreadable.
    pub uid: Option<u32>,
    /// Owner user name if resolvable.
    pub user: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketProto {
    Tcp,
    Udp,
    /// Raw IP socket (SOCK_RAW).
    Raw,
    /// Link-layer packet socket (Linux AF_PACKET) – used by sniffers and by
    /// "magic packet" backdoors.
    Packet,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketState {
    Listen,
    Established,
    /// UDP / raw sockets have no connection state.
    Stateless,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SocketInfo {
    pub proto: SocketProto,
    /// None for packet sockets.
    pub local: Option<SocketAddr>,
    pub remote: Option<SocketAddr>,
    pub state: SocketState,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    /// Kernel socket inode (Linux) for cross-referencing.
    pub inode: Option<u64>,
}

impl SocketInfo {
    /// True for a TCP listener or an unconnected UDP socket bound to a port.
    pub fn is_listening(&self) -> bool {
        match self.proto {
            SocketProto::Tcp => self.state == SocketState::Listen,
            SocketProto::Udp => self.remote.map(|r| r.port() == 0 || r.ip().is_unspecified()).unwrap_or(true),
            _ => false,
        }
    }

    /// True if the socket is bound to all interfaces (0.0.0.0 / ::).
    pub fn is_wildcard_bound(&self) -> bool {
        self.local.map(|a| a.ip().is_unspecified()).unwrap_or(false)
    }
}

/// An autostart / persistence mechanism found on the system.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    /// Mechanism, e.g. `cron`, `systemd`, `registry-run`, `rc.conf`.
    pub mechanism: String,
    /// Where it is configured (file path or registry key + value name).
    pub location: String,
    /// The command / target that will be executed.
    pub command: String,
    /// Scope (`system`, `user:<name>`), if known.
    pub scope: Option<String>,
}

/// Verdict of a code-signature check (Authenticode on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    /// Signature present, intact and chaining to a trusted root.
    Valid,
    /// No signature, neither embedded nor in a system catalog.
    Unsigned,
    /// Signature present but broken: the file was modified after signing.
    Invalid,
    /// Signature intact, but the certificate is not trusted (untrusted root,
    /// expired without timestamp, revoked or explicitly distrusted).
    Untrusted,
    /// The check itself failed (policy, I/O); no verdict.
    Unknown,
}

impl SignatureState {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureState::Valid => "valid",
            SignatureState::Unsigned => "unsigned",
            SignatureState::Invalid => "invalid",
            SignatureState::Untrusted => "untrusted",
            SignatureState::Unknown => "unknown",
        }
    }
}

/// Code signature of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSignature {
    pub state: SignatureState,
    /// Subject name of the signing certificate, if one was found.
    pub signer: Option<String>,
    /// True if the file is signed through a system catalog, not embedded.
    pub catalog: bool,
    /// Raw status of the OS check, e.g. `0x800B0100 TRUST_E_NOSIGNATURE`.
    pub detail: String,
}

impl FileSignature {
    pub fn is_valid(&self) -> bool {
        self.state == SignatureState::Valid
    }

    /// Certificate revoked or explicitly distrusted: typical for stolen
    /// code-signing keys. Only known from the local cache (checks are offline).
    pub fn is_revoked(&self) -> bool {
        self.detail.contains("REVOKED") || self.detail.contains("DISTRUST")
    }

    /// One-line summary for evidence fields.
    pub fn summary(&self) -> String {
        let mut s = self.state.as_str().to_string();
        if self.catalog {
            s.push_str(" (catalog)");
        }
        if let Some(signer) = &self.signer {
            s.push_str(", signer: ");
            s.push_str(signer);
        }
        if self.state != SignatureState::Valid {
            s.push_str(", ");
            s.push_str(&self.detail);
        }
        s
    }
}

/// Result of a collection step that may be partial.
#[derive(Debug, Clone, PartialEq)]
pub struct Collected<T> {
    pub items: Vec<T>,
    /// Problems encountered (permission denied, unsupported feature …).
    pub warnings: Vec<String>,
    /// False if the result is known to be incomplete (typically privileges).
    pub complete: bool,
}

impl<T> Collected<T> {
    pub fn complete(items: Vec<T>) -> Self {
        Collected { items, warnings: Vec::new(), complete: true }
    }

    pub fn partial(items: Vec<T>, warnings: Vec<String>) -> Self {
        Collected { items, warnings, complete: false }
    }

    pub fn empty_unsupported(what: &str) -> Self {
        Collected {
            items: Vec::new(),
            warnings: vec![format!("{what} is not supported on this platform yet")],
            complete: false,
        }
    }
}

impl<T> Default for Collected<T> {
    fn default() -> Self {
        Collected::complete(Vec::new())
    }
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("not supported on this platform: {0}")]
    Unsupported(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// OS abstraction used by all portable check modules.
///
/// Implementations must be **read-only**: they may read files, query APIs
/// and enumerate objects, but must never modify system state.
pub trait Platform: Send + Sync {
    fn host_info(&self) -> HostInfo;

    fn privileges(&self) -> PrivilegeInfo;

    /// Processes as reported by the regular OS API (the "API view").
    fn processes(&self) -> Result<Collected<ProcessInfo>, PlatformError>;

    /// TCP/UDP (and where available raw/packet) sockets.
    fn sockets(&self) -> Result<Collected<SocketInfo>, PlatformError>;

    /// Autostart / persistence entries (cron, services, Run keys …).
    fn persistence_entries(&self) -> Result<Collected<PersistenceEntry>, PlatformError>;

    /// Directories worth a signature scan by default ("hot spots": temp
    /// directories, autostart folders, …). Must be cheap to scan.
    fn default_scan_paths(&self) -> Vec<PathBuf>;

    /// Critical system files/directories for integrity baselines.
    fn critical_paths(&self) -> Vec<PathBuf>;

    /// Directories that are writable by unprivileged users. Executables
    /// running from here are suspicious.
    fn user_writable_dirs(&self) -> Vec<PathBuf>;

    /// Code signature of an executable file, verified offline (no
    /// revocation or URL retrieval). `None` where the platform has no
    /// signature scheme the scanner checks (currently everything except
    /// Windows) or the file cannot be opened.
    fn file_signature(&self, _path: &Path) -> Option<FileSignature> {
        None
    }

    /// A path from which the executable image of a running process can be
    /// read for hashing and signature scans. Normally its executable; where
    /// the platform can still read a deleted or memory-only (memfd) image
    /// through the process (Linux `/proc/<pid>/exe`), that path instead.
    fn process_image(&self, p: &ProcessInfo) -> Option<PathBuf> {
        if p.exe_deleted { None } else { p.exe.clone() }
    }
}
