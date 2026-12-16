//! A small, dependency-free, non-following directory walker.
//!
//! * never follows symlinks (prevents loops and escaping the scan root),
//! * optionally stays on the root's filesystem (skips /proc, network mounts),
//! * counts permission errors instead of failing,
//! * honours a maximum depth and a skip list.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_depth: usize,
    pub same_filesystem: bool,
    pub skip: Vec<PathBuf>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions { max_depth: 8, same_filesystem: true, skip: default_skip() }
    }
}

/// Pseudo filesystems that must never be walked.
pub fn default_skip() -> Vec<PathBuf> {
    if cfg!(unix) { ["/proc", "/sys", "/dev/pts", "/run/user"].iter().map(PathBuf::from).collect() } else { Vec::new() }
}

#[derive(Debug, Default, Clone)]
pub struct WalkStats {
    pub files: u64,
    pub dirs: u64,
    pub denied: u64,
    pub errors: u64,
}

pub struct Entry<'a> {
    pub path: &'a Path,
    /// `symlink_metadata` – describes the link itself for symlinks.
    pub meta: &'a Metadata,
    pub depth: usize,
}

/// Walk `root`, calling `visit` for every non-directory entry (regular files,
/// symlinks, devices …). Directories themselves are reported via `visit_dir`
/// if given.
pub fn walk(root: &Path, opts: &WalkOptions, visit: &mut dyn FnMut(&Entry<'_>)) -> WalkStats {
    walk_until(root, opts, &mut |e| {
        visit(e);
        true
    })
}

/// Like [`walk`], but stops as soon as `visit` returns `false`.
pub fn walk_until(root: &Path, opts: &WalkOptions, visit: &mut dyn FnMut(&Entry<'_>) -> bool) -> WalkStats {
    let mut stats = WalkStats::default();
    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) => {
            count_err(&mut stats, &e);
            return stats;
        }
    };
    if !root_meta.is_dir() {
        stats.files += 1;
        let _ = visit(&Entry { path: root, meta: &root_meta, depth: 0 });
        return stats;
    }
    let root_dev = device_of(&root_meta);
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        stats.dirs += 1;
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                count_err(&mut stats, &e);
                continue;
            }
        };
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    count_err(&mut stats, &e);
                    continue;
                }
            };
            let path = entry.path();
            if opts.skip.contains(&path) {
                continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    count_err(&mut stats, &e);
                    continue;
                }
            };
            if meta.is_dir() {
                if depth + 1 > opts.max_depth {
                    continue;
                }
                if opts.same_filesystem && device_of(&meta) != root_dev {
                    continue;
                }
                stack.push((path, depth + 1));
            } else {
                stats.files += 1;
                if !visit(&Entry { path: &path, meta: &meta, depth: depth + 1 }) {
                    return stats;
                }
            }
        }
    }
    stats
}

fn count_err(stats: &mut WalkStats, e: &io::Error) {
    if e.kind() == io::ErrorKind::PermissionDenied {
        stats.denied += 1;
    } else {
        stats.errors += 1;
    }
}

#[cfg(unix)]
fn device_of(m: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    m.dev()
}

#[cfg(not(unix))]
fn device_of(_m: &Metadata) -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_until_stops_early() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            fs::write(dir.path().join(format!("f{i}")), b"x").unwrap();
        }
        let mut n = 0;
        let st = walk_until(dir.path(), &WalkOptions::default(), &mut |_| {
            n += 1;
            n < 3
        });
        assert_eq!(n, 3);
        assert_eq!(st.files, 3);
    }

    #[test]
    fn walks_respecting_depth_and_skip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::create_dir_all(root.join("skipme")).unwrap();
        fs::write(root.join("top.txt"), b"1").unwrap();
        fs::write(root.join("a/one.txt"), b"1").unwrap();
        fs::write(root.join("a/b/c/deep.txt"), b"1").unwrap();
        fs::write(root.join("skipme/x.txt"), b"1").unwrap();

        let opts = WalkOptions { max_depth: 2, same_filesystem: true, skip: vec![root.join("skipme")] };
        let mut seen = Vec::new();
        walk(root, &opts, &mut |e| seen.push(e.path.file_name().unwrap().to_string_lossy().to_string()));
        seen.sort();
        assert_eq!(seen, vec!["one.txt", "top.txt"]);
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("real")).unwrap();
        fs::write(root.join("real/f"), b"1").unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        let mut n = 0;
        let stats = walk(root, &WalkOptions::default(), &mut |e| {
            if e.meta.is_file() {
                n += 1;
            }
        });
        assert_eq!(n, 1);
        assert_eq!(stats.files, 2); // file + symlink entry
    }

    #[test]
    fn single_file_root() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        fs::write(&f, b"x").unwrap();
        let mut n = 0;
        walk(&f, &WalkOptions::default(), &mut |_| n += 1);
        assert_eq!(n, 1);
    }
}
