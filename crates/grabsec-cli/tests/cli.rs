//! End-to-end tests of the `grabsec` binary.

use std::process::Command;

fn grabsec() -> Command {
    Command::new(env!("CARGO_BIN_EXE_grabsec"))
}

/// The EICAR test string, assembled at runtime so this source file itself
/// does not trigger anti-virus scanners.
#[cfg(unix)]
fn eicar() -> String {
    let parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE", "!$H+H*"];
    parts.concat()
}

#[test]
fn lists_modules() {
    let out = grabsec().arg("modules").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    for id in ["hash-scan", "yara-scan", "persistence", "processes", "network", "integrity-baseline"] {
        assert!(s.contains(id), "module {id} missing:\n{s}");
    }
}

// Windows Defender removes the EICAR file the moment it is written, so this
// test runs on Unix only; `detects_listed_hash` covers the hash path everywhere.
#[cfg(unix)]
#[test]
fn detects_eicar_by_hash_and_yara_json() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("eicar.com"), eicar()).unwrap();
    std::fs::write(dir.path().join("benign.txt"), "hello world").unwrap();

    let out = grabsec()
        .args(["scan", "--modules", "hash-scan,yara-scan", "--format", "json", "--quiet", "--path"])
        .arg(dir.path())
        .output()
        .unwrap();
    // findings >= high => exit code 1
    assert_eq!(out.status.code(), Some(1), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["tool"], "grabsec");
    let findings = report["findings"].as_array().unwrap();
    let hash = findings.iter().find(|f| f["rule_id"] == "MAL-HASH-001").expect("hash finding");
    assert_eq!(hash["severity"], "critical");
    assert_eq!(hash["analysis"], "static");
    assert!(hash["location"].as_str().unwrap().ends_with("eicar.com"));
    let yara = findings.iter().find(|f| f["rule_id"] == "MAL-YARA-001").expect("yara finding");
    assert_eq!(yara["evidence"]["rule"], "GrabSEC_EICAR_Test_File");
    assert!(findings.iter().all(|f| !f["location"].as_str().unwrap_or("").ends_with("benign.txt")));
    assert_eq!(report["summary"]["highest"], "critical");
}

#[test]
fn detects_listed_hash() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let sample = data.join("sample.bin");
    std::fs::write(&sample, b"grabsec test sample, not malware").unwrap();
    // SHA-256 of the sample, computed by grabsec itself
    let out = grabsec().arg("hash").arg(&sample).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let sha = text.lines().find_map(|l| l.trim().strip_prefix("sha256")).unwrap().trim().to_string();
    let list = dir.path().join("bad.txt");
    std::fs::write(&list, format!("{sha};Test.Sample\n")).unwrap();

    let out = grabsec()
        .args(["scan", "-m", "hash-scan", "--no-builtin", "-f", "json", "-q", "--hashes"])
        .arg(&list)
        .arg("--path")
        .arg(&data)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let f = &report["findings"][0];
    assert_eq!(f["rule_id"], "MAL-HASH-001");
    assert_eq!(f["severity"], "critical");
    assert_eq!(f["evidence"]["sha256"], sha.as_str());
}

#[test]
fn custom_rules_and_hash_lists() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("sample.bin"), b"MZ\x90\x00 totally-evil-marker").unwrap();
    let rules = dir.path().join("my.yar");
    std::fs::write(
        &rules,
        "rule Custom_Marker { meta: severity = \"medium\" strings: $a = \"totally-evil-marker\" condition: uint16(0) == 0x5A4D and $a }",
    )
    .unwrap();
    let out = grabsec()
        .args(["scan", "-m", "yara-scan", "--no-builtin", "-f", "json", "-q", "--fail-on", "critical", "--rules"])
        .arg(&rules)
        .arg("--path")
        .arg(&data)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let f = &report["findings"][0];
    assert_eq!(f["evidence"]["rule"], "Custom_Marker");
    assert_eq!(f["severity"], "medium");
}

#[test]
fn baseline_roundtrip_detects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let watched = dir.path().join("watched");
    std::fs::create_dir(&watched).unwrap();
    std::fs::write(watched.join("tool"), b"original").unwrap();
    let base = dir.path().join("base.json");
    let st = grabsec().args(["baseline", "create", "--out"]).arg(&base).arg("--path").arg(&watched).output().unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));

    std::fs::write(watched.join("tool"), b"trojaned").unwrap();
    std::fs::write(watched.join("new"), b"x").unwrap();
    let out = grabsec()
        .args(["scan", "-m", "integrity-baseline", "-f", "json", "-q", "--baseline"])
        .arg(&base)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<&str> = report["findings"].as_array().unwrap().iter().filter_map(|f| f["rule_id"].as_str()).collect();
    assert!(ids.contains(&"INT-001"), "{ids:?}");
    assert!(ids.contains(&"INT-004"), "{ids:?}");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn rejects_unknown_module() {
    let out = grabsec().args(["scan", "-m", "does-not-exist", "-q"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown module"));
}

#[test]
fn full_default_scan_produces_valid_json() {
    // Runs every default module against the live host (unprivileged in CI).
    // The slow dpkg verification only exists on Linux.
    let mut args = vec!["scan", "-f", "json", "-q", "--min-severity", "info"];
    if cfg!(target_os = "linux") {
        args.extend(["-x", "linux-pkg-integrity"]);
    }
    let out = grabsec().args(&args).output().unwrap();
    assert!(matches!(out.status.code(), Some(0 | 1)), "{}", String::from_utf8_lossy(&out.stderr));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    for m in report["modules"].as_array().unwrap() {
        assert_ne!(m["status"]["state"], "failed", "module failed: {m}");
    }
    for f in report["findings"].as_array().unwrap() {
        assert!(matches!(f["analysis"].as_str(), Some("static" | "dynamic")));
        assert!(!f["reason"].as_str().unwrap().is_empty(), "finding without reason: {f}");
    }
}

/// The shipped binary must not match its own built-in signatures
/// (regression: v0.1.1 embedded the YARA rules in clear text).
#[test]
fn binary_does_not_detect_itself() {
    let exe = env!("CARGO_BIN_EXE_grabsec");
    let out = Command::new(exe)
        // large limit: a skipped (too big) debug binary would pass vacuously
        .args(["scan", "-q", "--no-color", "-f", "json", "-m", "yara-scan,hash-scan", "--max-file-size", "4G"])
        .args(["--path", exe])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let yara = v["modules"].as_array().unwrap().iter().find(|m| m["id"] == "yara-scan").unwrap();
    assert_eq!(yara["inspected"], 1, "binary was not scanned: {yara}");
    let hits: Vec<_> = v["findings"].as_array().unwrap().iter().map(|f| f["title"].to_string()).collect();
    assert!(hits.is_empty(), "self-detection: {hits:?}");
}

/// Suppression lists: a critical finding needs a location-bound entry, the
/// hidden finding is counted, and a broken list stops the scan.
#[test]
fn suppression_list_hides_reviewed_finding() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let sample = data.join("sample.bin");
    std::fs::write(&sample, b"grabsec suppression test sample").unwrap();
    let out = grabsec().arg("hash").arg(&sample).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let sha = text.lines().find_map(|l| l.trim().strip_prefix("sha256")).unwrap().trim().to_string();
    let list = dir.path().join("bad.txt");
    std::fs::write(&list, format!("{sha};Test.Sample\n")).unwrap();

    let scan = |sup: &std::path::Path| {
        grabsec()
            .args(["scan", "-m", "hash-scan", "--no-builtin", "-f", "json", "-q", "--hashes"])
            .arg(&list)
            .arg("--path")
            .arg(&data)
            .arg("--suppress")
            .arg(sup)
            .output()
            .unwrap()
    };

    // without location: critical findings are not hidden
    let broad = dir.path().join("broad.toml");
    std::fs::write(&broad, "[[suppress]]\nrule = \"MAL-HASH-001\"\nreason = \"test\"\n").unwrap();
    let out = scan(&broad);
    assert_eq!(out.status.code(), Some(1));
    let r: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["summary"]["total"], 1);
    assert_eq!(r["suppressions"][0]["matched"], 0);

    // with location: hidden, counted, exit code 0
    let narrow = dir.path().join("narrow.toml");
    let pattern = format!("{}*", data.display());
    std::fs::write(
        &narrow,
        format!("[[suppress]]\nrule = \"MAL-HASH-001\"\nlocation = '{pattern}'\nreason = \"test\"\n"),
    )
    .unwrap();
    let out = scan(&narrow);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let r: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["summary"]["total"], 0);
    assert_eq!(r["summary"]["suppressed_by_list"], 1);
    assert_eq!(r["suppressions"][0]["matched"], 1);
    assert_eq!(r["suppressions"][0]["state"], "active");

    // typo in a key: error, no scan
    let typo = dir.path().join("typo.toml");
    std::fs::write(&typo, "[[suppress]]\nrule = \"MAL-HASH-001\"\nloction = \"/x\"\nreason = \"test\"\n").unwrap();
    let out = scan(&typo);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("loction"));
}

/// grabsec.toml: relative paths, settings and inline suppressions end to end.
#[test]
fn config_file_drives_scan() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let sample = data.join("sample.bin");
    std::fs::write(&sample, b"grabsec config test sample").unwrap();
    let out = grabsec().arg("hash").arg(&sample).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let sha = text.lines().find_map(|l| l.trim().strip_prefix("sha256")).unwrap().trim().to_string();
    std::fs::write(dir.path().join("bad.txt"), format!("{sha};Test.Sample\n")).unwrap();
    let cfg = dir.path().join("grabsec.toml");
    let base = "[scan]\nmodules = [\"hash-scan\"]\nno-builtin = true\nhashes = [\"bad.txt\"]\npaths = [\"data\"]\n";
    std::fs::write(&cfg, base).unwrap();

    let run = |extra: &[&str]| {
        let out = grabsec().args(["scan", "-f", "json", "-q", "--config"]).arg(&cfg).args(extra).output().unwrap();
        let r: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("stderr: {}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code(), r)
    };

    // relative paths resolved against the config file: the sample is found
    let (code, r) = run(&[]);
    assert_eq!(code, Some(1));
    assert_eq!(r["findings"][0]["rule_id"], "MAL-HASH-001");
    assert!(r["config_file"].as_str().unwrap().ends_with("grabsec.toml"));

    // command line wins over the file
    let (code, _) = run(&["--fail-on", "critical", "-m", "processes"]);
    assert_eq!(code, Some(0));

    // inline suppression with location hides the critical finding
    std::fs::write(
        &cfg,
        format!(
            "{base}\n[[suppress]]\nrule = \"MAL-HASH-001\"\nlocation = '{}*'\nreason = \"lab sample\"\n",
            data.display()
        ),
    )
    .unwrap();
    let (code, r) = run(&[]);
    assert_eq!(code, Some(0));
    assert_eq!(r["summary"]["suppressed_by_list"], 1);
}
