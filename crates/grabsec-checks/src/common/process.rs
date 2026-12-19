//! `processes`: runtime inspection of running processes (dynamic), plus
//! signature checks of their executables (static).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use grabsec_core::module::ModuleError;
use grabsec_core::util::read_limited;
use grabsec_core::{
    AnalysisKind, Category, CheckModule, FileSignature, Finding, ModuleOutput, OsFamily, PrivilegeNeed, ProcessInfo,
    ScanContext, Severity,
};

use super::filescan::{hash_finding, yara_findings};
use super::signing::signature_finding;
use crate::patterns;
use crate::resources::Resources;

pub struct Processes {
    pub res: Arc<Resources>,
}

/// Windows system processes and the directory they must run from.
const WINDOWS_SYSTEM_PROCS: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsaiso.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dwm.exe",
    "conhost.exe",
    "dllhost.exe",
    "ctfmon.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "wmiprvse.exe",
    "taskhost.exe",
    "taskhostex.exe",
    "lsm.exe",
];

/// Is `p` inside any of `dirs` (case-insensitive on Windows paths)?
pub fn is_under(p: &Path, dirs: &[PathBuf], case_insensitive: bool) -> bool {
    let norm = |x: &Path| {
        let s = x.to_string_lossy().replace('\\', "/");
        if case_insensitive { s.to_ascii_lowercase() } else { s }
    };
    let ps = norm(p);
    dirs.iter().any(|d| {
        let ds = norm(d);
        let ds = ds.trim_end_matches('/');
        !ds.is_empty() && ps.len() > ds.len() && ps.starts_with(ds) && ps.as_bytes()[ds.len()] == b'/'
    })
}

/// Identity of an executable image: the file behind it (device and inode
/// on Unix, so forks of one deleted binary are scanned once), else the path.
fn image_key(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata(path) {
            return format!("{}:{}", m.dev(), m.ino());
        }
    }
    path.display().to_string()
}

/// Damerau-Levenshtein distance (optimal string alignment): insertions,
/// deletions, substitutions and adjacent transpositions cost 1.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[a.len()][b.len()]
}

/// How trustworthy a Windows `ProgramData` location is. `ProgramData` itself
/// is writable by standard users, but vendor folders usually get restrictive
/// ACLs from their installer. Without an ACL check (roadmap) GrabSEC treats
/// it as a weaker signal than real temp directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramDataClass {
    /// Not below ProgramData.
    Outside,
    /// Known OS component folder (Defender platform, Windows itself).
    OsComponent,
    /// Any other ProgramData path.
    Other,
}

pub fn classify_program_data(exe: &Path, program_data: &str) -> ProgramDataClass {
    let e = exe.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    let pd = format!("{}\\", program_data.to_ascii_lowercase().trim_end_matches('\\'));
    if !e.starts_with(&pd) {
        return ProgramDataClass::Outside;
    }
    let rest = &e[pd.len()..];
    const OS: &[&str] = &[
        "microsoft\\windows defender\\platform\\",
        "microsoft\\windows defender advanced threat protection\\",
        "microsoft\\windows\\",
    ];
    if OS.iter().any(|o| rest.starts_with(o)) { ProgramDataClass::OsComponent } else { ProgramDataClass::Other }
}

/// Windows: a system process name running from outside System32/SysWOW64.
pub fn windows_masquerade(name: &str, exe: Option<&Path>, system_root: &str) -> Option<String> {
    let lname = name.to_ascii_lowercase();
    if WINDOWS_SYSTEM_PROCS.contains(&lname.as_str()) {
        let exe = exe?;
        let e = exe.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        let root = system_root.to_ascii_lowercase().trim_end_matches('\\').to_string();
        // a few system processes live in a fixed subdirectory of System32
        let sub = match lname.as_str() {
            "wmiprvse.exe" => "wbem\\",
            _ => "",
        };
        let ok = [format!("{root}\\system32\\{sub}"), format!("{root}\\syswow64\\{sub}")]
            .iter()
            .any(|d| e.starts_with(d.as_str()) && !e[d.len()..].contains('\\'));
        return (!ok).then(|| format!("system process name '{name}' runs from unexpected path {}", exe.display()));
    }
    // typosquatting: one edit away from a system process name
    WINDOWS_SYSTEM_PROCS
        .iter()
        .find(|s| edit_distance(&lname, s) == 1)
        .map(|s| format!("process name '{name}' imitates system process '{s}'"))
}

/// Linux: user-space process pretending to be a kernel thread (`[kworker/0:1]`).
pub fn linux_kthread_masquerade(p: &ProcessInfo) -> bool {
    let looks_kthread = p.cmdline.as_deref().is_some_and(|c| {
        let c = c.trim();
        c.starts_with('[') && c.ends_with(']')
    });
    looks_kthread && p.exe.is_some()
}

impl CheckModule for Processes {
    fn id(&self) -> &'static str {
        "processes"
    }
    fn description(&self) -> &'static str {
        "Running processes: deleted/fileless executables, temp-dir execution, masquerading, suspicious command lines, signature match of executables"
    }
    fn category(&self) -> Category {
        Category::Malware
    }
    fn analysis(&self) -> AnalysisKind {
        AnalysisKind::Dynamic
    }
    fn privilege_need(&self) -> PrivilegeNeed {
        PrivilegeNeed::Recommended
    }

    fn run(&self, ctx: &ScanContext<'_>) -> Result<ModuleOutput, ModuleError> {
        let mut out = ModuleOutput::new();
        let procs = ctx.platform.processes()?;
        out.absorb_warnings(procs.complete, &procs.warnings);
        let family = ctx.platform.host_info().os_family;
        let win = family == OsFamily::Windows;
        let writable = ctx.platform.user_writable_dirs();
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        let self_pid = std::process::id();
        let mut scanned_exes: HashSet<String> = HashSet::new();
        // signature per executable path, verified once (Windows only)
        let mut signatures: HashMap<PathBuf, Option<FileSignature>> = HashMap::new();

        for p in &procs.items {
            out.inspected += 1;
            if p.pid == self_pid {
                continue;
            }
            let loc = format!("pid {} ({})", p.pid, p.name);
            let sig: Option<FileSignature> = match &p.exe {
                Some(exe) if !p.exe_deleted => {
                    signatures.entry(exe.clone()).or_insert_with(|| ctx.platform.file_signature(exe)).clone()
                }
                _ => None,
            };
            let signed = sig.as_ref().is_some_and(FileSignature::is_valid);
            let base = |id: &str, sev: Severity, title: String| {
                Finding::new(id, sev, AnalysisKind::Dynamic, Category::Malware, title)
                    .location(loc.clone())
                    .evidence("pid", p.pid)
                    .evidence("name", &p.name)
                    .evidence_opt("exe", p.exe.as_ref().map(|e| e.display().to_string()))
                    .evidence_opt("cmdline", p.cmdline.as_ref())
                    .evidence_opt("user", p.user.as_ref().or(p.uid.map(|u| u.to_string()).as_ref()))
                    .evidence_opt("signature", sig.as_ref().map(FileSignature::summary))
            };
            let exe_str = p.exe.as_ref().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();

            // fileless (memfd) execution
            if exe_str.starts_with("/memfd:") {
                out.push(
                    base("PROC-002", Severity::High, "Process runs from an in-memory file (memfd)".into())
                        .reason(
                            "The executable lives only in memory (memfd_create). This 'fileless' technique is \
                             used by malware to avoid leaving a file on disk; few legitimate programs do this.",
                        )
                        .recommendation("Dump the process memory (/proc/<pid>/exe can be copied) and analyse it."),
                );
            } else if p.exe_deleted {
                let in_tmp = p.exe.as_deref().is_some_and(|e| is_under(e, &writable, win));
                out.push(
                    base(
                        "PROC-001",
                        if in_tmp { Severity::High } else { Severity::Medium },
                        "Executable was deleted while the process is running".into(),
                    )
                    .reason(
                        "The binary backing this process no longer exists on disk. Malware deletes itself \
                         after start to hinder analysis. Benign cause: the package was upgraded and the \
                         service not yet restarted (common for /usr paths).",
                    )
                    .recommendation(
                        "Check package upgrade history; recover the binary via /proc/<pid>/exe for analysis.",
                    ),
                );
            } else if let Some(exe) = &p.exe
                && win
                && classify_program_data(exe, &program_data) != ProgramDataClass::Outside
            {
                // validly signed vendor software in ProgramData is not worth a finding
                if classify_program_data(exe, &program_data) == ProgramDataClass::Other && !signed {
                    out.push(
                        base("PROC-003", Severity::Low, "Process executes from ProgramData".into())
                            .reason(
                                "ProgramData is writable by standard users by default, so malware often installs \
                                 itself there. Most software in vendor subfolders is legitimate (installers set \
                                 restrictive ACLs); GrabSEC does not check ACLs yet, so this is a weak signal.",
                            )
                            .recommendation("Verify the vendor folder, its ACL (icacls) and the file signature."),
                    );
                }
            } else if let Some(exe) = &p.exe
                && is_under(exe, &writable, win)
            {
                // signed installers and updaters unpack to temp: weaker signal
                let sev = if signed { Severity::Medium } else { Severity::High };
                out.push(
                    base("PROC-003", sev, "Process executes from a user-writable temporary location".into())
                        .reason(
                            "Executables started from temp/world-writable directories are a classic sign of \
                             droppers, miners and post-exploitation tools. Installers and some updaters do \
                             this legitimately for a short time; a valid code signature (see evidence) makes \
                             that more likely.",
                        )
                        .recommendation("Identify the parent process and how the file was created."),
                );
            }

            // masquerading
            match family {
                OsFamily::Linux if linux_kthread_masquerade(p) => out.push(
                    base("PROC-004", Severity::High, "User-space process disguised as a kernel thread".into())
                        .reason(
                            "The command line is set to a bracketed kernel-thread style name (e.g. \
                             '[kworker/0:1]'), but the process has a user-space executable. Real kernel \
                             threads have no executable. This is a common hiding trick of Linux malware.",
                        )
                        .recommendation("Inspect /proc/<pid>/exe and the process' network connections."),
                ),
                OsFamily::Windows => {
                    if let Some(why) = windows_masquerade(&p.name, p.exe.as_deref(), &system_root) {
                        out.push(
                            base("PROC-005", Severity::High, "Possible system process masquerading".into())
                                .reason(format!(
                                    "{why}. Malware commonly uses names of critical Windows processes to blend in."
                                ))
                                .recommendation("Verify the file's signature and location."),
                        );
                    }
                }
                _ => {}
            }

            // command line heuristics
            if let Some(cmd) = &p.cmdline {
                let hits = patterns::assess_process(cmd);
                if let Some(sev) = patterns::max_severity(&hits) {
                    out.push(
                        base("PROC-006", sev, "Suspicious process command line".into())
                            .reason(format!("Command line matches: {}.", patterns::describe(&hits)))
                            .recommendation("Review what this process does and who started it."),
                    );
                }
            }

            // static signature checks on the executable image (once per file);
            // deleted and memfd images are read through the process itself
            if let Some(image) = ctx.platform.process_image(p)
                && scanned_exes.insert(image_key(&image))
            {
                let gone = p.exe_deleted || exe_str.starts_with("/memfd:");
                let shown = match (&p.exe, gone) {
                    (Some(e), true) => format!("{} (deleted, read via {})", e.display(), image.display()),
                    _ => image.display().to_string(),
                };
                let ctxs = if gone {
                    format!("image of running process {loc}; the file is no longer on disk")
                } else {
                    format!("executable of running process {loc}")
                };
                if let Some(f) = hash_finding(&self.res, &image, Some(&ctxs)) {
                    out.push(f.location(shown.clone()).evidence("pid", p.pid));
                }
                if !gone
                    && let Some(exe) = &p.exe
                    && let Some(f) = sig.as_ref().and_then(|s| signature_finding(s, exe, &ctxs))
                {
                    out.push(f);
                }
                if !self.res.rules.is_empty()
                    && let Ok(meta) = std::fs::metadata(&image)
                    && meta.len() <= ctx.config.max_file_size
                    && let Ok(data) = read_limited(&image, ctx.config.max_file_size)
                {
                    let m = self.res.rules.scan(&data);
                    out.findings.extend(yara_findings(m, &shown, AnalysisKind::Static, "MAL-YARA-002", Some(&ctxs)));
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_containment() {
        let dirs = vec![PathBuf::from("/tmp"), PathBuf::from(r"C:\Users\Public\")];
        assert!(is_under(Path::new("/tmp/x/y"), &dirs, false));
        assert!(!is_under(Path::new("/tmpfoo/x"), &dirs, false));
        assert!(!is_under(Path::new("/tmp"), &dirs, false));
        assert!(is_under(Path::new(r"c:\users\public\evil.exe"), &dirs, true));
        assert!(!is_under(Path::new(r"c:\users\public\evil.exe"), &dirs, false));
    }

    #[test]
    fn windows_masquerading() {
        let root = r"C:\Windows";
        assert!(windows_masquerade("svchost.exe", Some(Path::new(r"C:\Windows\System32\svchost.exe")), root).is_none());
        assert!(windows_masquerade("svchost.exe", Some(Path::new(r"C:\Windows\SysWOW64\svchost.exe")), root).is_none());
        assert!(
            windows_masquerade("svchost.exe", Some(Path::new(r"C:\Users\bob\AppData\svchost.exe")), root).is_some()
        );
        assert!(windows_masquerade("lsass.exe", Some(Path::new(r"C:\Windows\System32\x\lsass.exe")), root).is_some());
        assert!(windows_masquerade("svchost.exe", None, root).is_none()); // unknown path: no claim
        assert!(
            windows_masquerade("WmiPrvSE.exe", Some(Path::new(r"C:\Windows\System32\wbem\WmiPrvSE.exe")), root)
                .is_none()
        );
        assert!(
            windows_masquerade("WmiPrvSE.exe", Some(Path::new(r"C:\Windows\System32\WmiPrvSE.exe")), root).is_some()
        );
        assert!(windows_masquerade("scvhost.exe", None, root).is_some()); // typo-squat
        assert!(windows_masquerade("lsas.exe", None, root).is_some());
        assert!(windows_masquerade("notepad.exe", None, root).is_none());
        assert!(windows_masquerade("chrome.exe", None, root).is_none());
        assert!(windows_masquerade("dashost.exe", None, root).is_none()); // legit, 2 edits from dllhost
        assert!(windows_masquerade("svch0st.exe", None, root).is_some());
    }

    #[test]
    fn program_data_classes() {
        let pd = r"C:\ProgramData";
        let c = |p: &str| classify_program_data(Path::new(p), pd);
        assert_eq!(
            c(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"),
            ProgramDataClass::OsComponent
        );
        assert_eq!(c(r"c:\programdata\GitHub\agent.exe"), ProgramDataClass::Other);
        assert_eq!(c(r"C:\ProgramData2\x.exe"), ProgramDataClass::Outside);
        assert_eq!(c(r"C:\Windows\x.exe"), ProgramDataClass::Outside);
    }

    #[test]
    fn kthread_masquerade() {
        let mut p = ProcessInfo {
            pid: 99,
            name: "kworker".into(),
            cmdline: Some("[kworker/0:2]".into()),
            ..Default::default()
        };
        assert!(!linux_kthread_masquerade(&p)); // no exe -> real kernel thread or unreadable
        p.exe = Some(PathBuf::from("/tmp/.k"));
        assert!(linux_kthread_masquerade(&p));
    }

    #[test]
    fn levenshtein() {
        assert_eq!(edit_distance("svchost", "scvhost"), 1);
        assert_eq!(edit_distance("dashost", "dllhost"), 2);
        assert_eq!(edit_distance("lsass", "lsas"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
    }
}
