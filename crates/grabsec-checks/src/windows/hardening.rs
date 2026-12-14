//! Security-relevant Windows configuration read from the registry.
//!
//! All values are read from `HKLM`; a missing value means "OS default",
//! which is stated in each finding's explanation. Group Policy values
//! (`SOFTWARE\Policies\…`) take precedence over local settings where
//! Windows does the same. Static analysis: configuration at rest.

use std::io;

use grabsec_core::module::ModuleError;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ScanContext, Severity,
};
use grabsec_platform::parsers_windows::RegValue;
use grabsec_platform::windows::registry::{RegKey, Root};

pub struct WindowsHardening;

/// Registry access abstraction (HKLM paths), so the rules are testable with
/// a fake registry.
pub(crate) trait RegSource {
    fn get(&self, path: &str, name: &str) -> Option<RegValue>;
    fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue)>>;

    fn dword(&self, path: &str, name: &str) -> Option<u32> {
        self.get(path, name)?.as_u32()
    }
}

struct LiveRegistry;

impl RegSource for LiveRegistry {
    fn get(&self, path: &str, name: &str) -> Option<RegValue> {
        RegKey::open(Root::LocalMachine, path).ok()?.value(name).ok().flatten()
    }

    fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue)>> {
        RegKey::open(Root::LocalMachine, path)?.values()
    }
}

fn finding(id: &str, sev: Severity, title: &str, location: String) -> Finding {
    Finding::new(id, sev, AnalysisKind::Static, Category::Hardening, title).location(location)
}

fn hklm(path: &str, name: &str) -> String {
    format!(r"HKLM\{path} [{name}]")
}

const FW_LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
const FW_POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
const UAC: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const WDIGEST: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const SMB_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const SMB1_CLIENT: &str = r"SYSTEM\CurrentControlSet\Services\mrxsmb10";
const TS: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const DEFENDER_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const DEFENDER_RTP_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const DEFENDER_EXCL: &str = r"SOFTWARE\Microsoft\Windows Defender\Exclusions";
const DNSCLIENT_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";

/// Paths in user-writable locations make Defender exclusions dangerous.
fn risky_exclusion(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    ["\\temp", "\\appdata\\", "\\users\\public", "\\downloads", "\\programdata", "\\windows\\temp", "$recycle.bin"]
        .iter()
        .any(|s| p.contains(s))
        || p.ends_with(":\\")
        || p == "c:"
}

pub(crate) fn evaluate(reg: &dyn RegSource, out: &mut ModuleOutput) {
    // --- Firewall ---------------------------------------------------------
    for (local, policy, label) in [
        ("DomainProfile", "DomainProfile", "Domain"),
        ("StandardProfile", "PrivateProfile", "Private"),
        ("PublicProfile", "PublicProfile", "Public"),
    ] {
        out.inspected += 1;
        let pol_path = format!(r"{FW_POLICY}\{policy}");
        let loc_path = format!(r"{FW_LOCAL}\{local}");
        let (value, source) = match reg.dword(&pol_path, "EnableFirewall") {
            Some(v) => (Some(v), hklm(&pol_path, "EnableFirewall")),
            None => (reg.dword(&loc_path, "EnableFirewall"), hklm(&loc_path, "EnableFirewall")),
        };
        if value == Some(0) {
            out.push(
                finding(
                    "WIN-HARD-001",
                    Severity::High,
                    &format!("Windows Firewall disabled ({label} profile)"),
                    source,
                )
                .reason(
                    "The host firewall is switched off for this network profile, so every listening service is \
                         reachable from the network. Malware and attackers commonly disable the firewall. (Default \
                         when unset: enabled.)",
                )
                .evidence("profile", label)
                .recommendation("Re-enable the firewall for this profile (or document the compensating control)."),
            );
        }
    }

    // --- UAC ----------------------------------------------------------------
    out.inspected += 2;
    if reg.dword(UAC, "EnableLUA") == Some(0) {
        out.push(
            finding("WIN-HARD-002", Severity::High, "User Account Control (UAC) disabled", hklm(UAC, "EnableLUA"))
                .reason(
                    "EnableLUA=0 turns off UAC: administrators always run with a full token and processes can \
                     elevate silently. (Default when unset: 1 = enabled.)",
                )
                .recommendation("Set EnableLUA to 1 and reboot."),
        );
    }
    if reg.dword(UAC, "ConsentPromptBehaviorAdmin") == Some(0) {
        out.push(
            finding(
                "WIN-HARD-003",
                Severity::Medium,
                "UAC elevates administrators without prompting",
                hklm(UAC, "ConsentPromptBehaviorAdmin"),
            )
            .reason(
                "ConsentPromptBehaviorAdmin=0 elevates without consent prompt, which lets malware running as an \
                 admin user gain full privileges unnoticed. (Default: 5 = prompt for non-Windows binaries.)",
            )
            .recommendation("Set ConsentPromptBehaviorAdmin to 5 (default) or 2 (always prompt on secure desktop)."),
        );
    }

    // --- Credentials --------------------------------------------------------
    out.inspected += 2;
    if reg.dword(WDIGEST, "UseLogonCredential") == Some(1) {
        out.push(
            finding(
                "WIN-HARD-004",
                Severity::High,
                "WDigest stores clear-text credentials in LSASS",
                hklm(WDIGEST, "UseLogonCredential"),
            )
            .reason(
                "UseLogonCredential=1 makes LSASS keep plaintext passwords in memory, which credential dumpers \
                 (e.g. Mimikatz) read directly. Attackers set this value to harvest passwords at the next logon. \
                 (Default on Windows 8.1+/2012R2+: unset = disabled.)",
            )
            .recommendation("Delete the value or set it to 0, then investigate who changed it."),
        );
    }
    let ppl = reg.dword(LSA, "RunAsPPL");
    if ppl.unwrap_or(0) == 0 {
        out.push(
            finding("WIN-HARD-005", Severity::Low, "LSA protection (RunAsPPL) not enabled", hklm(LSA, "RunAsPPL"))
                .reason(
                    "Without LSA protection, any administrator-level process can open LSASS and dump credentials. \
                     (Default: not enabled on most editions before Windows 11 22H2.) Note: on recent Windows 11 \
                     builds LSA protection may be enabled through UEFI/policy without this value.",
                )
                .evidence("RunAsPPL", ppl.map(|v| v.to_string()).unwrap_or_else(|| "unset".into()))
                .recommendation("Enable LSA protection (RunAsPPL=1 or 2) after testing driver/plug-in compatibility."),
        );
    }

    // --- SMBv1 --------------------------------------------------------------
    out.inspected += 2;
    if reg.dword(SMB_SERVER, "SMB1").is_some_and(|v| v != 0) {
        out.push(
            finding("WIN-HARD-006", Severity::Medium, "SMBv1 server enabled", hklm(SMB_SERVER, "SMB1"))
                .reason(
                    "SMBv1 is obsolete and was the vector of EternalBlue/WannaCry/NotPetya. (Default on current \
                     Windows: unset and the SMB1 feature not installed.)",
                )
                .recommendation("Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false)."),
        );
    }
    if let Some(start) = reg.dword(SMB1_CLIENT, "Start").filter(|s| *s != 4) {
        out.push(
            finding("WIN-HARD-007", Severity::Low, "SMBv1 client driver installed", hklm(SMB1_CLIENT, "Start"))
                .reason(
                    "The mrxsmb10 driver (SMBv1 client) is installed and not disabled. It is only needed for very \
                     old file servers. (Default on current Windows: not installed.)",
                )
                .evidence("Start", start)
                .recommendation("Remove the 'SMB 1.0/CIFS Client' Windows feature if not required."),
        );
    }

    // --- RDP ----------------------------------------------------------------
    out.inspected += 2;
    if reg.dword(TS, "fDenyTSConnections") == Some(0) {
        out.push(
            finding("WIN-HARD-008", Severity::Info, "Remote Desktop is enabled", hklm(TS, "fDenyTSConnections"))
                .reason(
                    "RDP accepts connections. This is common on servers, but RDP is a frequent target of brute \
                     force and of attackers moving laterally. (Default: 1 = RDP disabled.)",
                )
                .recommendation("Restrict RDP to a VPN/jump host and require NLA and MFA."),
        );
        if reg.dword(RDP_TCP, "UserAuthentication") == Some(0) {
            out.push(
                finding(
                    "WIN-HARD-009",
                    Severity::Medium,
                    "RDP without Network Level Authentication",
                    hklm(RDP_TCP, "UserAuthentication"),
                )
                .reason(
                    "With NLA disabled, the login screen is exposed before authentication, which increases the \
                     attack surface (pre-auth vulnerabilities such as BlueKeep) and eases brute force. (Default: \
                     1 = NLA required.)",
                )
                .recommendation("Set UserAuthentication to 1."),
            );
        }
    }

    // --- Auto logon ---------------------------------------------------------
    out.inspected += 1;
    let auto = reg.get(WINLOGON, "AutoAdminLogon").map(|v| v.as_string());
    if auto.as_deref().map(str::trim) == Some("1") {
        let has_pw = reg.get(WINLOGON, "DefaultPassword").is_some_and(|v| !v.is_empty_string());
        let user = reg.get(WINLOGON, "DefaultUserName").map(|v| v.as_string());
        let f = if has_pw {
            finding(
                "WIN-HARD-010",
                Severity::High,
                "Automatic logon with password stored in the registry",
                hklm(WINLOGON, "DefaultPassword"),
            )
            .reason(
                "AutoAdminLogon=1 with a DefaultPassword value stores the account password in clear text in \
                 HKLM, readable by administrators and backup tools. (The password itself is not included in this \
                 report.)",
            )
            .recommendation("Disable automatic logon, delete DefaultPassword and rotate the account password.")
        } else {
            finding("WIN-HARD-011", Severity::Low, "Automatic logon enabled", hklm(WINLOGON, "AutoAdminLogon"))
                .reason(
                    "The machine logs on a user automatically at boot (password likely stored as an LSA secret). \
                     Anyone with physical access gets an interactive session.",
                )
                .recommendation("Disable AutoAdminLogon unless this is a dedicated kiosk system.")
        };
        out.push(f.evidence_opt("DefaultUserName", user));
    }

    // --- Defender -----------------------------------------------------------
    out.inspected += 2;
    if reg.dword(DEFENDER_POL, "DisableAntiSpyware") == Some(1) {
        out.push(
            finding(
                "WIN-HARD-012",
                Severity::High,
                "Microsoft Defender disabled by policy",
                hklm(DEFENDER_POL, "DisableAntiSpyware"),
            )
            .reason(
                "The DisableAntiSpyware policy turns off Defender Antivirus. Legitimate when a third-party AV is \
                 installed (which normally sets this itself), but also a common malware/attacker action. \
                 (Default: unset.)",
            )
            .recommendation("Verify that another AV/EDR product is active; otherwise remove the policy."),
        );
    }
    if reg.dword(DEFENDER_RTP_POL, "DisableRealtimeMonitoring") == Some(1) {
        out.push(
            finding(
                "WIN-HARD-013",
                Severity::High,
                "Defender real-time protection disabled by policy",
                hklm(DEFENDER_RTP_POL, "DisableRealtimeMonitoring"),
            )
            .reason(
                "Real-time scanning is disabled through policy, so files are no longer scanned on access. \
                 Attackers set this before deploying payloads. (Default: unset.)",
            )
            .recommendation("Remove the policy value unless a replacement product is active."),
        );
    }
    for kind in ["Paths", "Processes", "Extensions"] {
        let path = format!(r"{DEFENDER_EXCL}\{kind}");
        match reg.values(&path) {
            Ok(vals) => {
                for (name, _) in vals {
                    out.inspected += 1;
                    let risky = kind != "Extensions" && risky_exclusion(&name);
                    let sev = if risky { Severity::Medium } else { Severity::Low };
                    out.push(
                        finding(
                            "WIN-HARD-014",
                            sev,
                            &format!("Defender exclusion ({kind}): {name}"),
                            format!(r"HKLM\{path}"),
                        )
                        .reason(if risky {
                            "Defender does not scan this location although it is writable by normal users. \
                                 Malware adds such exclusions to protect its payloads."
                        } else {
                            "Defender skips this item. Exclusions are a common way for attackers to hide \
                                 payloads; each one should be justified."
                        })
                        .evidence("exclusion", &name)
                        .recommendation("Review and remove unneeded exclusions; check who added them (event 5007)."),
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                out.limit("Defender exclusion list not readable (needs elevation / SYSTEM on recent Windows)");
            }
            Err(_) => {}
        }
    }

    // --- LLMNR ----------------------------------------------------------------
    out.inspected += 1;
    if reg.dword(DNSCLIENT_POL, "EnableMulticast") != Some(0) {
        out.push(
            finding(
                "WIN-HARD-015",
                Severity::Low,
                "LLMNR name resolution not disabled",
                hklm(DNSCLIENT_POL, "EnableMulticast"),
            )
            .reason(
                "Link-Local Multicast Name Resolution is active (default when the policy is unset). Attackers on \
                     the local network answer LLMNR queries to capture NTLM hashes (Responder).",
            )
            .recommendation("Disable LLMNR via Group Policy (Turn off multicast name resolution)."),
        );
    }
}

impl CheckModule for WindowsHardening {
    fn id(&self) -> &'static str {
        "windows-hardening"
    }

    fn description(&self) -> &'static str {
        "Registry-based hardening checks: firewall, UAC, WDigest, LSA, SMBv1, RDP/NLA, auto-logon, Defender, LLMNR"
    }

    fn category(&self) -> Category {
        Category::Hardening
    }

    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Static
    }

    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::None
    }

    fn os_families(&self) -> &'static [OsFamily] {
        &[OsFamily::Windows]
    }

    fn run(&self, _ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        evaluate(&LiveRegistry, &mut out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeReg {
        vals: HashMap<(String, String), RegValue>,
        denied_paths: Vec<String>,
    }

    impl FakeReg {
        fn set(mut self, path: &str, name: &str, v: RegValue) -> Self {
            self.vals.insert((path.to_string(), name.to_string()), v);
            self
        }
    }

    impl RegSource for FakeReg {
        fn get(&self, path: &str, name: &str) -> Option<RegValue> {
            self.vals.get(&(path.to_string(), name.to_string())).cloned()
        }
        fn values(&self, path: &str) -> io::Result<Vec<(String, RegValue)>> {
            if self.denied_paths.iter().any(|p| p == path) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(self.vals.iter().filter(|((p, _), _)| p == path).map(|((_, n), v)| (n.clone(), v.clone())).collect())
        }
    }

    fn ids(out: &ModuleOutput) -> Vec<&str> {
        out.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn hardened_defaults_only_low_findings() {
        let reg = FakeReg::default().set(LSA, "RunAsPPL", RegValue::Dword(1)).set(
            DNSCLIENT_POL,
            "EnableMulticast",
            RegValue::Dword(0),
        );
        let mut out = ModuleOutput::new();
        evaluate(&reg, &mut out);
        assert!(out.findings.is_empty(), "{:?}", ids(&out));
    }

    #[test]
    fn weak_configuration_detected() {
        let reg = FakeReg::default()
            .set(&format!(r"{FW_LOCAL}\PublicProfile"), "EnableFirewall", RegValue::Dword(0))
            .set(UAC, "EnableLUA", RegValue::Dword(0))
            .set(WDIGEST, "UseLogonCredential", RegValue::Dword(1))
            .set(TS, "fDenyTSConnections", RegValue::Dword(0))
            .set(RDP_TCP, "UserAuthentication", RegValue::Dword(0))
            .set(WINLOGON, "AutoAdminLogon", RegValue::Str("1".into()))
            .set(WINLOGON, "DefaultPassword", RegValue::Str("secret".into()))
            .set(&format!(r"{DEFENDER_EXCL}\Paths"), r"C:\Users\bob\AppData\Local\Temp", RegValue::Dword(0));
        let mut out = ModuleOutput::new();
        evaluate(&reg, &mut out);
        let ids = ids(&out);
        for id in [
            "WIN-HARD-001",
            "WIN-HARD-002",
            "WIN-HARD-004",
            "WIN-HARD-005",
            "WIN-HARD-008",
            "WIN-HARD-009",
            "WIN-HARD-010",
            "WIN-HARD-014",
            "WIN-HARD-015",
        ] {
            assert!(ids.contains(&id), "missing {id}: {ids:?}");
        }
        // the password itself must never end up in the report
        assert!(out.findings.iter().all(|f| !format!("{f:?}").contains("secret")));
        let excl = out.findings.iter().find(|f| f.rule_id == "WIN-HARD-014").unwrap();
        assert_eq!(excl.severity, Severity::Medium);
    }

    #[test]
    fn firewall_policy_overrides_local_setting() {
        let reg = FakeReg::default()
            .set(&format!(r"{FW_LOCAL}\DomainProfile"), "EnableFirewall", RegValue::Dword(0))
            .set(&format!(r"{FW_POLICY}\DomainProfile"), "EnableFirewall", RegValue::Dword(1));
        let mut out = ModuleOutput::new();
        evaluate(&reg, &mut out);
        assert!(!ids(&out).contains(&"WIN-HARD-001"));
    }

    #[test]
    fn denied_exclusions_become_limitation() {
        let reg = FakeReg { denied_paths: vec![format!(r"{DEFENDER_EXCL}\Paths")], ..Default::default() };
        let mut out = ModuleOutput::new();
        evaluate(&reg, &mut out);
        assert_eq!(out.limitations.len(), 1);
    }

    #[test]
    fn exclusion_risk() {
        assert!(risky_exclusion(r"C:\Windows\Temp\x"));
        assert!(risky_exclusion(r"C:\"));
        assert!(!risky_exclusion(r"D:\SQLData"));
    }
}
