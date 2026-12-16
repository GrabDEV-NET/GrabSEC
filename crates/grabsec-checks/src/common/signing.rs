//! Code-signature verdicts shared by the process and persistence modules.
//!
//! The platform verifies signatures offline (Authenticode via
//! `WinVerifyTrust` on Windows; other platforms report nothing). This module
//! turns broken or untrusted signatures into findings.

use std::path::Path;

use grabsec_core::{AnalysisKind, Category, FileSignature, Finding, Severity, SignatureState};

/// Extensions of Windows PE images that carry Authenticode signatures.
const PE_EXTENSIONS: &[&str] = &["exe", "dll", "sys", "scr", "com", "ocx", "cpl", "drv", "efi"];

/// Does the path look like a PE image (by extension)?
pub fn is_pe_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| PE_EXTENSIONS.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

/// SIG-001 / SIG-002 for a broken or untrusted signature; `None` otherwise.
pub fn signature_finding(sig: &FileSignature, path: &Path, context: &str) -> Option<Finding> {
    let (id, sev, title, reason) = match sig.state {
        SignatureState::Invalid => (
            "SIG-001",
            Severity::High,
            "Broken code signature: file was modified after signing",
            format!(
                "The file carries an Authenticode signature, but it does not match the content ({}). \
                 The file was patched or infected after signing, or it is corrupt. Vendors do not ship \
                 files like this.",
                sig.detail
            ),
        ),
        SignatureState::Untrusted if sig.is_revoked() => (
            "SIG-002",
            Severity::High,
            "Code signed with a revoked or distrusted certificate",
            format!(
                "The signing certificate was revoked or explicitly distrusted ({}). This is typical for \
                 stolen code-signing keys used to sign malware. GrabSEC checks offline, so this verdict \
                 comes from the local certificate stores and cache.",
                sig.detail
            ),
        ),
        SignatureState::Untrusted => (
            "SIG-002",
            Severity::Medium,
            "Code signature is not trusted",
            format!(
                "The signature is intact, but its certificate does not chain to a trusted root or is \
                 not valid for code signing ({}). Self-signed and test certificates are used by \
                 in-house tools and by malware alike.",
                sig.detail
            ),
        ),
        _ => return None,
    };
    Some(
        Finding::new(id, sev, AnalysisKind::Static, Category::Malware, title)
            .location(path.display().to_string())
            .reason(reason)
            .evidence("context", context)
            .evidence("signature", sig.summary())
            .evidence_opt("signer", sig.signer.as_ref())
            .recommendation("Compare the file with a known-good copy from the vendor and check its origin."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(state: SignatureState, detail: &str) -> FileSignature {
        FileSignature { state, signer: Some("Example Corp".into()), catalog: false, detail: detail.into() }
    }

    #[test]
    fn pe_extensions() {
        assert!(is_pe_path(Path::new(r"C:\x\App.EXE")));
        assert!(is_pe_path(Path::new(r"C:\x\drv.sys")));
        assert!(!is_pe_path(Path::new(r"C:\x\run.ps1")));
        assert!(!is_pe_path(Path::new("/usr/bin/ls")));
    }

    #[test]
    fn verdicts_to_findings() {
        let p = Path::new(r"C:\x\a.exe");
        assert!(signature_finding(&sig(SignatureState::Valid, "0x00000000 ERROR_SUCCESS"), p, "t").is_none());
        assert!(signature_finding(&sig(SignatureState::Unsigned, "0x800B0100 TRUST_E_NOSIGNATURE"), p, "t").is_none());
        let f = signature_finding(&sig(SignatureState::Invalid, "0x80096010 TRUST_E_BAD_DIGEST"), p, "t").unwrap();
        assert_eq!((f.rule_id.as_str(), f.severity), ("SIG-001", Severity::High));
        let f = signature_finding(&sig(SignatureState::Untrusted, "0x800B0109 CERT_E_UNTRUSTEDROOT"), p, "t").unwrap();
        assert_eq!((f.rule_id.as_str(), f.severity), ("SIG-002", Severity::Medium));
        let f = signature_finding(&sig(SignatureState::Untrusted, "0x800B010C CERT_E_REVOKED"), p, "t").unwrap();
        assert_eq!((f.rule_id.as_str(), f.severity), ("SIG-002", Severity::High));
    }
}
