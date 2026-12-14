//! A minimal, safe, **read-only** wrapper around the Win32 registry API.
//!
//! Keys are always opened with `KEY_READ | KEY_WOW64_64KEY` so a 32-bit
//! build still sees the native 64-bit view; the 32-bit view is read through
//! explicit `Wow6432Node` paths.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, RegCloseKey, RegEnumKeyExW,
    RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};

pub use crate::parsers_windows::RegValue;
use crate::parsers_windows::decode_reg_value;

/// Predefined root keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    LocalMachine,
    CurrentUser,
    Users,
}

impl Root {
    fn hkey(self) -> HKEY {
        match self {
            Root::LocalMachine => HKEY_LOCAL_MACHINE,
            Root::CurrentUser => HKEY_CURRENT_USER,
            Root::Users => HKEY_USERS,
        }
    }

    pub fn prefix(self) -> &'static str {
        match self {
            Root::LocalMachine => "HKLM",
            Root::CurrentUser => "HKCU",
            Root::Users => "HKU",
        }
    }
}

/// NUL-terminated UTF-16 string.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win_err(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// An open registry key; closed on drop.
#[derive(Debug)]
pub struct RegKey(HKEY);

// SAFETY: registry handles may be used from any thread.
unsafe impl Send for RegKey {}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: we own the handle and close it exactly once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl RegKey {
    /// Open `root\path` read-only.
    pub fn open(root: Root, path: &str) -> io::Result<RegKey> {
        Self::open_raw(root.hkey(), path)
    }

    /// Open a subkey of this key read-only.
    pub fn open_sub(&self, path: &str) -> io::Result<RegKey> {
        Self::open_raw(self.0, path)
    }

    fn open_raw(parent: HKEY, path: &str) -> io::Result<RegKey> {
        let w = wide(path);
        let mut out: HKEY = ptr::null_mut();
        // SAFETY: `w` is NUL-terminated and outlives the call; `out` is a
        // valid out-pointer. Read-only access mask.
        let rc = unsafe { RegOpenKeyExW(parent, w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut out) };
        if rc == ERROR_SUCCESS { Ok(RegKey(out)) } else { Err(win_err(rc)) }
    }

    /// Names of all direct subkeys.
    pub fn subkeys(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 256]; // max key name length is 255 chars
        for index in 0u32.. {
            let mut len = name.len() as u32;
            // SAFETY: buffer and length are valid; optional params are null.
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            match rc {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&name[..len as usize])),
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(win_err(other)),
            }
        }
        Ok(out)
    }

    /// All values (name, decoded value). The default value has an empty name.
    pub fn values(&self) -> io::Result<Vec<(String, RegValue)>> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 16384]; // max value name length 16383
        let mut data = vec![0u8; 4096];
        let mut index = 0u32;
        loop {
            let mut name_len = name.len() as u32;
            let mut data_len = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: all buffers are valid for the lengths passed.
            let rc = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    ptr::null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let n = String::from_utf16_lossy(&name[..name_len as usize]);
                    let len = (data_len as usize).min(data.len());
                    out.push((n, decode_reg_value(ty, &data[..len])));
                    index += 1;
                }
                ERROR_MORE_DATA => {
                    // data_len now holds the required size; retry same index
                    let need = (data_len as usize).max(data.len() * 2);
                    if need > 16 * 1024 * 1024 {
                        index += 1; // absurdly large value: skip
                        continue;
                    }
                    data.resize(need, 0);
                }
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(win_err(other)),
            }
        }
        Ok(out)
    }

    /// A single value; `Ok(None)` if it does not exist.
    pub fn value(&self, name: &str) -> io::Result<Option<RegValue>> {
        let w = wide(name);
        let mut ty = 0u32;
        let mut len = 0u32;
        // SAFETY: size query with null data pointer.
        let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), ptr::null(), &mut ty, ptr::null_mut(), &mut len) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(win_err(rc));
        }
        // Values may grow between the calls; retry a few times.
        for _ in 0..4 {
            let mut buf = vec![0u8; len as usize + 2];
            let mut got = buf.len() as u32;
            // SAFETY: `buf` is valid for `got` bytes.
            let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), ptr::null(), &mut ty, buf.as_mut_ptr(), &mut got) };
            match rc {
                ERROR_SUCCESS => {
                    let n = (got as usize).min(buf.len());
                    return Ok(Some(decode_reg_value(ty, &buf[..n])));
                }
                ERROR_MORE_DATA => len = got,
                ERROR_FILE_NOT_FOUND => return Ok(None),
                other => return Err(win_err(other)),
            }
        }
        Err(io::Error::other("registry value kept changing size"))
    }
}

/// Read one value, treating every error (missing key, access denied) as
/// absent.
pub fn read_value(root: Root, path: &str, name: &str) -> Option<RegValue> {
    RegKey::open(root, path).ok()?.value(name).ok().flatten()
}

pub fn read_u32(root: Root, path: &str, name: &str) -> Option<u32> {
    read_value(root, path, name)?.as_u32()
}

pub fn read_string(root: Root, path: &str, name: &str) -> Option<String> {
    read_value(root, path, name).map(|v| v.as_string())
}
