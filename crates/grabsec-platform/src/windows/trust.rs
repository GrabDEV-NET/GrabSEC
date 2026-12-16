//! Authenticode verification with `WinVerifyTrust`, embedded signatures
//! first, then system catalogs (most in-box Windows binaries are only
//! catalog-signed). Strictly offline: no revocation checks and no URL
//! retrieval, so a scan never triggers network traffic. Read-only: the file
//! is opened for reading with full sharing.

use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use grabsec_core::platform::{FileSignature, SignatureState};
use windows_sys::Win32::Foundation::{GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows_sys::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

use super::process::Handle;
use crate::parsers_windows::{catalog_member_tag, classify_trust_status, trust_status_text};

/// Verify the signature of `path`. `None` if the file cannot be opened.
pub fn verify_file(path: &Path) -> Option<FileSignature> {
    let wpath: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: NUL-terminated path; read-only open with full sharing.
    let file = Handle(unsafe {
        CreateFileW(
            wpath.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    });
    if file.0.is_null() || file.0 == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut info = WINTRUST_FILE_INFO {
        cbStruct: mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wpath.as_ptr(),
        hFile: file.0,
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = trust_data(WTD_CHOICE_FILE);
    data.Anonymous.pFile = &mut info;
    // SAFETY: `data` points to `info`, which outlives the call.
    let (code, signer) = unsafe { run(&mut data) };
    let (state, _) = classify_trust_status(code);
    if state != SignatureState::Unsigned {
        return Some(FileSignature { state, signer, catalog: false, detail: trust_status_text(code) });
    }
    // SAFETY: valid open file handle and NUL-terminated path.
    if let Some((code, signer)) = unsafe { verify_catalog(file.0, &wpath) } {
        let (cstate, _) = classify_trust_status(code);
        return Some(FileSignature { state: cstate, signer, catalog: true, detail: trust_status_text(code) });
    }
    Some(FileSignature { state, signer: None, catalog: false, detail: trust_status_text(code) })
}

fn trust_data(choice: u32) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    }
}

/// Run WinVerifyTrust, read the signer and release the state data.
///
/// # Safety
/// The union member selected by `data.dwUnionChoice` must point to a valid
/// structure that outlives this call.
unsafe fn run(data: &mut WINTRUST_DATA) -> (i32, Option<String>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: guaranteed by the caller; no UI (WTD_UI_NONE).
    let code = unsafe { WinVerifyTrust(ptr::null_mut(), &mut action, (data as *mut WINTRUST_DATA).cast()) };
    // SAFETY: state data is either null or owned by this verification.
    let signer = unsafe { signer_name(data.hWVTStateData) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: releases the state data allocated by the verify call.
    unsafe { WinVerifyTrust(ptr::null_mut(), &mut action, (data as *mut WINTRUST_DATA).cast()) };
    (code, signer)
}

/// Subject name of the leaf certificate of the first signer.
///
/// # Safety
/// `state` must be null or WinVerifyTrust state data that is still open.
unsafe fn signer_name(state: HANDLE) -> Option<String> {
    if state.is_null() {
        return None;
    }
    // SAFETY: pointers come from wintrust and are null-checked before use;
    // they stay valid until the state data is closed.
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let ctx = (*cert).pCert;
        let n = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, ptr::null(), ptr::null_mut(), 0);
        if n <= 1 {
            return None;
        }
        let mut buf = vec![0u16; n as usize];
        let n = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, ptr::null(), buf.as_mut_ptr(), n);
        if n <= 1 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..n as usize - 1]))
    }
}

/// Releases a catalog admin context on drop.
struct CatAdmin(isize);

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: context acquired by CryptCATAdminAcquireContext2.
        unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// Look the file's hash up in the system catalogs (SHA-256 first, then
/// SHA-1 for older catalogs) and verify the catalog entry.
///
/// # Safety
/// `file` must be an open, readable file handle; `wpath` NUL-terminated.
unsafe fn verify_catalog(file: HANDLE, wpath: &[u16]) -> Option<(i32, Option<String>)> {
    let sha256: Vec<u16> = "SHA256".encode_utf16().chain(std::iter::once(0)).collect();
    for alg in [sha256.as_ptr(), ptr::null()] {
        let mut raw = 0isize;
        // SAFETY: out-pointer is valid; null algorithm selects SHA-1.
        if unsafe { CryptCATAdminAcquireContext2(&mut raw, &DRIVER_ACTION_VERIFY, alg, ptr::null(), 0) } == 0 {
            continue;
        }
        let admin = CatAdmin(raw);
        let mut len = 0u32;
        // SAFETY: size query with a null buffer, then the real call.
        unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, ptr::null_mut(), 0) };
        if len == 0 || len > 64 {
            continue;
        }
        let mut hash = vec![0u8; len as usize];
        // SAFETY: buffer of `len` bytes.
        if unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, hash.as_mut_ptr(), 0) } == 0 {
            continue;
        }
        // SAFETY: hash buffer of `len` bytes; no previous catalog.
        let cat = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), len, 0, ptr::null_mut()) };
        if cat == 0 {
            continue;
        }
        let mut ci = CATALOG_INFO { cbStruct: mem::size_of::<CATALOG_INFO>() as u32, wszCatalogFile: [0; 260] };
        // SAFETY: valid catalog context and output struct.
        let found = unsafe { CryptCATCatalogInfoFromContext(cat, &mut ci, 0) } != 0;
        let result = if found {
            let tag: Vec<u16> =
                catalog_member_tag(&hash[..len as usize]).encode_utf16().chain(std::iter::once(0)).collect();
            let mut cinfo = WINTRUST_CATALOG_INFO {
                cbStruct: mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                dwCatalogVersion: 0,
                pcwszCatalogFilePath: ci.wszCatalogFile.as_ptr(),
                pcwszMemberTag: tag.as_ptr(),
                pcwszMemberFilePath: wpath.as_ptr(),
                hMemberFile: file,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: len,
                pcCatalogContext: ptr::null_mut(),
                hCatAdmin: admin.0,
            };
            let mut data = trust_data(WTD_CHOICE_CATALOG);
            data.Anonymous.pCatalog = &mut cinfo;
            // SAFETY: `cinfo` and the buffers it points to outlive the call.
            Some(unsafe { run(&mut data) })
        } else {
            None
        };
        // SAFETY: catalog context returned by CryptCATAdminEnumCatalogFromHash.
        unsafe { CryptCATAdminReleaseCatalogContext(admin.0, cat, 0) };
        if result.is_some() {
            return result;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(file: &str) -> std::path::PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Path::new(&root).join("System32").join(file)
    }

    #[test]
    fn windows_system_files_are_signed() {
        for f in ["kernel32.dll", "notepad.exe", "cmd.exe"] {
            let sig = verify_file(&system32(f)).expect("system file opens");
            assert_eq!(sig.state, SignatureState::Valid, "{f}: {sig:?}");
            assert!(sig.signer.as_deref().unwrap_or("").starts_with("Microsoft"), "{f}: {sig:?}");
        }
    }

    #[test]
    fn unsigned_and_tampered_files() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.exe");
        std::fs::write(&plain, b"MZ not really a program").unwrap();
        let sig = verify_file(&plain).unwrap();
        assert_eq!(sig.state, SignatureState::Unsigned, "{sig:?}");

        // a copy of an embedded-signed binary with one byte flipped after the
        // headers must fail the digest check
        let src = system32("notepad.exe");
        let mut data = std::fs::read(&src).unwrap();
        if verify_file(&src).is_some_and(|s| !s.catalog) {
            let i = data.len() / 2;
            data[i] ^= 0xff;
            let bad = dir.path().join("tampered.exe");
            std::fs::write(&bad, &data).unwrap();
            assert_eq!(verify_file(&bad).unwrap().state, SignatureState::Invalid);
        }
        assert!(verify_file(&dir.path().join("missing.exe")).is_none());
    }
}
