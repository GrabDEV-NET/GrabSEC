//! Windows autostart / persistence locations (registry, startup folders,
//! services, scheduled tasks). Read-only.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use grabsec_core::platform::{Collected, PersistenceEntry};

use super::registry::{RegKey, Root};
use super::{program_data, system_root, user_profiles};
use crate::parsers_windows::{decode_text_file, service_start_name, task_actions};

#[derive(Default)]
struct Collector {
    items: Vec<PersistenceEntry>,
    warnings: Vec<String>,
    denied: usize,
}

impl Collector {
    fn add(&mut self, mechanism: &str, location: String, command: String, scope: Option<String>) {
        self.items.push(PersistenceEntry { mechanism: mechanism.into(), location, command, scope });
    }

    fn err(&mut self, what: &str, e: &io::Error) {
        match e.kind() {
            io::ErrorKind::NotFound => {}
            io::ErrorKind::PermissionDenied => self.denied += 1,
            _ => self.warnings.push(format!("{what}: {e}")),
        }
    }

    fn open(&mut self, root: Root, path: &str) -> Option<RegKey> {
        match RegKey::open(root, path) {
            Ok(k) => Some(k),
            Err(e) => {
                self.err(&format!("{}\\{path}", root.prefix()), &e);
                None
            }
        }
    }

    /// Every value of a key is an autostart command (Run keys).
    fn run_key(&mut self, root: Root, path: &str, scope: Option<String>) {
        let Some(k) = self.open(root, path) else { return };
        match k.values() {
            Ok(vals) => {
                for (name, v) in vals {
                    if v.is_empty_string() {
                        continue;
                    }
                    let loc = format!("{}\\{path} [{name}]", root.prefix());
                    self.add("registry-run", loc, v.as_string(), scope.clone());
                }
            }
            Err(e) => self.err(path, &e),
        }
    }

    /// Selected named values of a key.
    fn named_values(&mut self, root: Root, path: &str, names: &[&str], mechanism: &str) {
        let Some(k) = self.open(root, path) else { return };
        for n in names {
            match k.value(n) {
                Ok(Some(v)) if !v.is_empty_string() => {
                    self.add(mechanism, format!("{}\\{path} [{n}]", root.prefix()), v.as_string(), None);
                }
                Ok(_) => {}
                Err(e) => self.err(path, &e),
            }
        }
    }

    fn finish(mut self) -> Collected<PersistenceEntry> {
        let complete = self.denied == 0 && self.warnings.is_empty();
        if self.denied > 0 {
            self.warnings
                .push(format!("{} persistence location(s) not readable (access denied; run elevated)", self.denied));
        }
        Collected { items: self.items, warnings: self.warnings, complete }
    }
}

const RUN_KEYS: [&str; 7] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\RunServices",
    r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];

fn registry(c: &mut Collector) {
    for k in RUN_KEYS {
        c.run_key(Root::LocalMachine, k, Some("system".into()));
    }
    // Per-user hives currently loaded (HKCU of every logged-on user).
    if let Some(users) = c.open(Root::Users, "") {
        match users.subkeys() {
            Ok(sids) => {
                for sid in sids.iter().filter(|s| !s.ends_with("_Classes")) {
                    for k in RUN_KEYS.iter().take(5) {
                        c.run_key(Root::Users, &format!("{sid}\\{k}"), Some(format!("user:{sid}")));
                    }
                }
            }
            Err(e) => c.err("HKU", &e),
        }
    }

    c.named_values(
        Root::LocalMachine,
        r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        &["Shell", "Userinit", "Taskman", "AppSetup"],
        "winlogon",
    );
    for p in [
        r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        r"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ] {
        c.named_values(Root::LocalMachine, p, &["AppInit_DLLs"], "appinit-dlls");
    }

    // Image File Execution Options: Debugger hijacks, SilentProcessExit.
    let ifeo = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    if let Some(k) = c.open(Root::LocalMachine, ifeo) {
        for exe in k.subkeys().unwrap_or_default() {
            if let Ok(sub) = k.open_sub(&exe) {
                if let Ok(Some(v)) = sub.value("Debugger") {
                    if !v.is_empty_string() {
                        c.add("ifeo-debugger", format!(r"HKLM\{ifeo}\{exe} [Debugger]"), v.as_string(), None);
                    }
                }
            }
        }
    }
    let spe = r"Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
    if let Some(k) = c.open(Root::LocalMachine, spe) {
        for exe in k.subkeys().unwrap_or_default() {
            if let Ok(sub) = k.open_sub(&exe) {
                if let Ok(Some(v)) = sub.value("MonitorProcess") {
                    c.add("silent-process-exit", format!(r"HKLM\{spe}\{exe} [MonitorProcess]"), v.as_string(), None);
                }
            }
        }
    }

    // Services and drivers (ImagePath, svchost ServiceDll).
    let svc_root = r"SYSTEM\CurrentControlSet\Services";
    if let Some(k) = c.open(Root::LocalMachine, svc_root) {
        for name in k.subkeys().unwrap_or_default() {
            let Ok(sub) = k.open_sub(&name) else { continue };
            let Ok(Some(img)) = sub.value("ImagePath") else { continue };
            let start = sub.value("Start").ok().flatten().and_then(|v| v.as_u32());
            let scope = start.map(|s| format!("start={}", service_start_name(s)));
            let mut cmd = img.as_string();
            if cmd.to_ascii_lowercase().contains("svchost") {
                if let Ok(Some(dll)) = sub.open_sub("Parameters").and_then(|p| p.value("ServiceDll")) {
                    cmd = format!("{cmd} [ServiceDll={}]", dll.as_string());
                }
            }
            c.add("service", format!(r"HKLM\{svc_root}\{name}"), cmd, scope);
        }
    }
}

fn startup_folders(c: &mut Collector) {
    let mut dirs: Vec<(PathBuf, Option<String>)> =
        vec![(program_data().join(r"Microsoft\Windows\Start Menu\Programs\StartUp"), Some("system".into()))];
    for (user, home) in user_profiles() {
        dirs.push((
            home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
            Some(format!("user:{user}")),
        ));
    }
    for (dir, scope) in dirs {
        match fs::read_dir(&dir) {
            Ok(rd) => {
                for e in rd.filter_map(Result::ok) {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    c.add("startup-folder", dir.display().to_string(), e.path().display().to_string(), scope.clone());
                }
            }
            Err(e) => c.err(&dir.display().to_string(), &e),
        }
    }
}

fn scheduled_tasks(c: &mut Collector, dir: &Path, depth: usize) {
    if depth > 8 {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            c.err(&dir.display().to_string(), &e);
            return;
        }
    };
    for e in rd.filter_map(Result::ok) {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            scheduled_tasks(c, &p, depth + 1);
        } else if ft.is_file() {
            match fs::read(&p) {
                Ok(bytes) if bytes.len() < 4 * 1024 * 1024 => {
                    for action in task_actions(&decode_text_file(&bytes)) {
                        c.add("scheduled-task", p.display().to_string(), action, None);
                    }
                }
                Ok(_) => {}
                Err(err) => c.err(&p.display().to_string(), &err),
            }
        }
    }
}

pub fn collect() -> Collected<PersistenceEntry> {
    let mut c = Collector::default();
    registry(&mut c);
    startup_folders(&mut c);
    scheduled_tasks(&mut c, &system_root().join(r"System32\Tasks"), 0);
    c.finish()
}
