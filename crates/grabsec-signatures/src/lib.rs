//! # grabsec-signatures
//!
//! Static-analysis building blocks, independent of the operating system:
//!
//! * [`hashing`] – streaming MD5/SHA-1/SHA-256 of files.
//! * [`hashdb`] – a set of known-bad hashes loaded from simple text lists
//!   (one hash per line, optional `;name`) and from abuse.ch CSV exports.
//! * [`feeds`] – readers for MalwareBazaar and ThreatFox CSV exports.
//! * [`yara`] – a pure-Rust engine for a documented *subset* of the YARA
//!   rule language. It keeps the binary free of C dependencies so it can be
//!   linked statically everywhere. Rules using YARA modules (`import "pe"`)
//!   are rejected with a clear message; see the roadmap for a `yara-x`
//!   backend.
//!
//! Signatures are only as good as they are current: a hash list detects
//! exactly the files it lists and nothing else.

pub mod feeds;
pub mod hashdb;
pub mod hashing;
pub mod yara;

pub use hashdb::{HashDb, HashHit, HashKind};
pub use hashing::{FileHashes, hash_bytes, hash_file};
