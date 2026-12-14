//! Linux persistence locations.

use std::path::Path;

use grabsec_core::platform::{Collected, PersistenceEntry};

use crate::parsers::CrontabKind;
use crate::unix::{self, persist::Collector};

pub fn collect() -> Collected<PersistenceEntry> {
    let mut c = Collector::default();

    // cron / anacron / at
    c.crontab(Path::new("/etc/crontab"), CrontabKind::System, None);
    c.crontab_dir(Path::new("/etc/cron.d"), CrontabKind::System);
    c.crontab_dir(Path::new("/var/spool/cron/crontabs"), CrontabKind::User); // Debian
    c.crontab_dir(Path::new("/var/spool/cron"), CrontabKind::User); // RHEL
    for d in ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"] {
        c.script_dir(Path::new(d), "cron-script");
    }
    c.script_dir(Path::new("/var/spool/cron/atjobs"), "at-job");

    // systemd (admin and runtime unit dirs; vendor units are package-owned
    // and covered by the integrity modules instead)
    for d in ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/etc/systemd/user"] {
        c.exec_units(Path::new(d), &["service", "timer", "socket", "path"], "systemd", None);
        for sub in ["multi-user.target.wants", "default.target.wants", "timers.target.wants"] {
            c.exec_units(&Path::new(d).join(sub), &["service"], "systemd", None);
        }
    }

    // SysV / rc.local / motd
    if Path::new("/etc/rc.local").exists() {
        c.script(Path::new("/etc/rc.local"), "rc.local", None);
    }
    c.script_dir(Path::new("/etc/update-motd.d"), "motd-script");

    // dynamic linker preload (classic userland rootkit vector)
    c.line_file(Path::new("/etc/ld.so.preload"), "ld.so.preload");

    // kernel module autoload
    c.line_file(Path::new("/etc/modules"), "module-autoload");
    for f in c.files_in(Path::new("/etc/modules-load.d")) {
        c.line_file(&f, "module-autoload");
    }

    // udev RUN+= / PROGRAM=
    for f in c.files_in(Path::new("/etc/udev/rules.d")) {
        if let Some(text) = c.read(&f) {
            for l in text.lines().map(str::trim) {
                if !l.starts_with('#') && (l.contains("RUN+=") || l.contains("RUN=") || l.contains("PROGRAM=")) {
                    c.add("udev", f.display().to_string(), l, None);
                }
            }
        }
    }

    // XDG autostart
    c.exec_units(Path::new("/etc/xdg/autostart"), &["desktop"], "xdg-autostart", None);

    // global shell init
    for f in ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc", "/etc/environment"] {
        if Path::new(f).exists() {
            c.script(Path::new(f), "shell-rc", Some("system".into()));
        }
    }
    for f in c.files_in(Path::new("/etc/profile.d")) {
        c.script(&f, "shell-rc", Some("system".into()));
    }

    // per-user
    for (user, home) in unix::home_dirs() {
        let scope = Some(format!("user:{user}"));
        c.shell_rc(&home, &user);
        c.authorized_keys(&home, &user);
        c.exec_units(&home.join(".config/autostart"), &["desktop"], "xdg-autostart", scope.clone());
        c.exec_units(&home.join(".config/systemd/user"), &["service", "timer"], "systemd", scope.clone());
        c.exec_units(&home.join(".config/systemd/user/default.target.wants"), &["service"], "systemd", scope);
    }

    c.finish()
}
