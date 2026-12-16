//! Lowering GrabSEC's own scheduling priority (`--low-priority`).
//!
//! This changes only the GrabSEC process itself, never the scanned system.
//! Call it before worker threads are started: on Linux nice value and I/O
//! priority are per thread and are inherited by threads created afterwards.

/// Lower CPU (and where possible I/O) priority of this process. Returns a
/// description of each applied setting; failures are returned as `Err`
/// entries so the caller can report them.
pub fn lower_priority() -> Vec<Result<&'static str, String>> {
    imp::lower()
}

#[cfg(target_os = "linux")]
mod imp {
    pub fn lower() -> Vec<Result<&'static str, String>> {
        let mut v = Vec::new();
        // SAFETY: plain syscall wrapper; who = 0 means the calling thread.
        let r = unsafe { libc::setpriority(libc::PRIO_PROCESS as _, 0, 10) };
        v.push(if r == 0 { Ok("nice 10") } else { Err(format!("setpriority: {}", std::io::Error::last_os_error())) });
        // ioprio_set(IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0))
        const IOPRIO_WHO_PROCESS: libc::c_long = 1;
        const IOPRIO_CLASS_IDLE: libc::c_long = 3;
        const IOPRIO_CLASS_SHIFT: libc::c_long = 13;
        // SAFETY: syscall with integer arguments only.
        let r = unsafe {
            libc::syscall(
                libc::SYS_ioprio_set,
                IOPRIO_WHO_PROCESS,
                0 as libc::c_long,
                IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT,
            )
        };
        v.push(if r == 0 {
            Ok("I/O class idle")
        } else {
            Err(format!("ioprio_set: {}", std::io::Error::last_os_error()))
        });
        v
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod imp {
    pub fn lower() -> Vec<Result<&'static str, String>> {
        // SAFETY: plain libc call; who = 0 means the calling process.
        let r = unsafe { libc::setpriority(libc::PRIO_PROCESS as _, 0, 10) };
        vec![if r == 0 { Ok("nice 10") } else { Err(format!("setpriority: {}", std::io::Error::last_os_error())) }]
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, PROCESS_MODE_BACKGROUND_BEGIN, SetPriorityClass};

    pub fn lower() -> Vec<Result<&'static str, String>> {
        // SAFETY: pseudo handle of the current process; no memory involved.
        let ok = unsafe { SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN) };
        vec![if ok != 0 {
            Ok("background mode (CPU, I/O and memory priority lowered)")
        } else {
            Err(format!("SetPriorityClass: {}", std::io::Error::last_os_error()))
        }]
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn lower() -> Vec<Result<&'static str, String>> {
        vec![Err("not supported on this platform".into())]
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lowering_priority_succeeds_for_own_process() {
        // Lowering one's own priority never needs privileges.
        let r = std::thread::spawn(super::lower_priority).join().unwrap();
        assert!(!r.is_empty());
        assert!(r[0].is_ok(), "{r:?}");
    }
}
