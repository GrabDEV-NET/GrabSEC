//! Streaming file hashing.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Hashes of one file. Only the requested algorithms are filled in.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct FileHashes {
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub size: u64,
}

/// Which digests to compute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    pub md5: bool,
    pub sha1: bool,
    pub sha256: bool,
}

impl Wanted {
    pub const ALL: Wanted = Wanted { md5: true, sha1: true, sha256: true };
    pub const SHA256: Wanted = Wanted { md5: false, sha1: false, sha256: true };
}

struct Hashers {
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
    size: u64,
}

impl Hashers {
    fn new(w: Wanted) -> Self {
        Hashers { md5: w.md5.then(Md5::new), sha1: w.sha1.then(Sha1::new), sha256: w.sha256.then(Sha256::new), size: 0 }
    }

    fn update(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        if let Some(h) = &mut self.md5 {
            h.update(data);
        }
        if let Some(h) = &mut self.sha1 {
            h.update(data);
        }
        if let Some(h) = &mut self.sha256 {
            h.update(data);
        }
    }

    fn finish(self) -> FileHashes {
        FileHashes {
            md5: self.md5.map(|h| hex(&h.finalize())),
            sha1: self.sha1.map(|h| hex(&h.finalize())),
            sha256: self.sha256.map(|h| hex(&h.finalize())),
            size: self.size,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash an in-memory buffer.
pub fn hash_bytes(data: &[u8], wanted: Wanted) -> FileHashes {
    let mut h = Hashers::new(wanted);
    h.update(data);
    h.finish()
}

/// Hash a file in 64 KiB chunks (constant memory).
pub fn hash_file(path: &Path, wanted: Wanted) -> io::Result<FileHashes> {
    hash_reader(File::open(path)?, wanted)
}

pub fn hash_reader(mut r: impl Read, wanted: Wanted) -> io::Result<FileHashes> {
    let mut h = Hashers::new(wanted);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
    }
    Ok(h.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        let h = hash_bytes(b"abc", Wanted::ALL);
        assert_eq!(h.md5.as_deref(), Some("900150983cd24fb0d6963f7d28e17f72"));
        assert_eq!(h.sha1.as_deref(), Some("a9993e364706816aba3e25717850c26c9cd0d89d"));
        assert_eq!(h.sha256.as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(h.size, 3);
    }

    #[test]
    fn only_requested_digests() {
        let h = hash_bytes(b"", Wanted::SHA256);
        assert!(h.md5.is_none() && h.sha1.is_none());
        assert_eq!(h.sha256.as_deref(), Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    }

    #[test]
    fn file_matches_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        assert_eq!(hash_file(&p, Wanted::ALL).unwrap(), hash_bytes(&data, Wanted::ALL));
    }
}
