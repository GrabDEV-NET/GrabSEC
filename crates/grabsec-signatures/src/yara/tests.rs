use super::*;

fn rs(src: &str) -> RuleSet {
    RuleSet::compile_str(src, "test.yar").unwrap_or_else(|e| panic!("compile failed: {e}"))
}

fn names(set: &RuleSet, data: &[u8]) -> Vec<String> {
    set.scan(data).into_iter().map(|m| m.rule).collect()
}

fn hits(src: &str, data: &[u8]) -> bool {
    !rs(src).scan(data).is_empty()
}

fn parse_err(src: &str) -> (usize, String) {
    match RuleSet::compile_str(src, "t.yar") {
        Err(YaraError::Parse { line, msg, .. }) => (line, msg),
        Err(e) => panic!("expected parse error, got {e}"),
        Ok(_) => panic!("expected parse error, got success"),
    }
}

#[test]
fn simple_text_rule_with_meta_and_tags() {
    let set = rs(r#"
        // comment
        rule Demo : malware test {
            meta:
                description = "demo rule"
                severity = "high"
                score = 75
                active = true
            strings:
                $a = "evil"
            condition:
                $a
        }"#);
    assert_eq!(set.len(), 1);
    assert_eq!(set.rule_names(), vec!["Demo"]);
    let m = set.scan(b"this is evil stuff");
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].tags, vec!["malware", "test"]);
    assert_eq!(m[0].meta_str("severity"), Some("high"));
    assert_eq!(m[0].meta_str("score"), Some("75"));
    assert_eq!(m[0].meta_str("active"), Some("true"));
    assert_eq!(m[0].strings[0].id, "$a");
    assert_eq!(m[0].strings[0].offset, 8);
    assert_eq!(m[0].strings[0].preview, "evil");
    assert!(set.scan(b"harmless").is_empty());
}

#[test]
fn text_escapes() {
    let src = r#"rule r { strings: $a = "a\"b\\c\x00\n" condition: $a }"#;
    assert!(hits(src, b"xx a\"b\\c\x00\n yy"));
    assert!(!hits(src, b"a\"b\\c"));
}

#[test]
fn nocase_modifier() {
    let src = r#"rule r { strings: $a = "MiMiKaTz" nocase condition: $a }"#;
    assert!(hits(src, b"run mimikatz.exe"));
    assert!(!hits(r#"rule r { strings: $a = "MiMiKaTz" condition: $a }"#, b"mimikatz"));
}

#[test]
fn wide_and_ascii_modifiers() {
    let wide = b"x\x00e\x00v\x00i\x00l\x00";
    let only_wide = r#"rule r { strings: $a = "evil" wide condition: $a }"#;
    assert!(hits(only_wide, wide));
    assert!(!hits(only_wide, b"evil"));
    let both = r#"rule r { strings: $a = "evil" wide ascii condition: $a }"#;
    assert!(hits(both, wide));
    assert!(hits(both, b"evil"));
}

#[test]
fn fullword_modifier() {
    let src = r#"rule r { strings: $a = "cmd" fullword condition: $a }"#;
    assert!(hits(src, b"run cmd.exe"));
    assert!(hits(src, b"cmd"));
    assert!(!hits(src, b"xcmdx"));
    assert!(!hits(src, b"cmdline"));
    // wide fullword
    let w = r#"rule r { strings: $a = "cmd" wide fullword condition: $a }"#;
    assert!(hits(w, b" \x00c\x00m\x00d\x00.\x00"));
    assert!(!hits(w, b"x\x00c\x00m\x00d\x00y\x00"));
}

#[test]
fn hex_strings_bytes_wildcards_jumps_alternation() {
    let src = r#"rule r { strings: $h = { 4D 5A ?? 00 [2-4] ( AA | BB CC ) ?F 1? } condition: $h }"#;
    assert!(hits(src, b"\x4D\x5A\x99\x00\x01\x02\xAA\x3F\x15"));
    assert!(hits(src, b"\x4D\x5A\x99\x00\x01\x02\x03\x04\xBB\xCC\xFF\x10"));
    // jump too long
    assert!(!hits(src, b"\x4D\x5A\x99\x00\x01\x02\x03\x04\x05\xAA\x3F\x15"));
    // nibble mismatch
    assert!(!hits(src, b"\x4D\x5A\x99\x00\x01\x02\xAA\x3E\x15"));
    // fixed and open jumps, newline bytes inside the jump
    let j = r#"rule r { strings: $h = { 01 [2] 02 [1-] 03 [-] 04 } condition: $h }"#;
    assert!(hits(j, b"\x01\n\n\x02\x09\x09\x09\x03\x04"));
    assert!(!hits(j, b"\x01\n\x02\x09\x03\x04"));
}

#[test]
fn hex_with_comments() {
    let src = "rule r { strings: $h = { 41 // A\n 42 /* B */ 43 } condition: $h }";
    assert!(hits(src, b"ABC"));
}

#[test]
fn regex_strings() {
    let src = r#"rule r { strings: $r = /stratum\+tcp:\/\/[a-z0-9.]+:[0-9]{2,5}/ condition: $r }"#;
    assert!(hits(src, b"connect stratum+tcp://pool.example.org:3333 now"));
    assert!(!hits(src, b"stratum+udp://pool:3333"));
    let i = r#"rule r { strings: $r = /invoke-expression/i condition: $r }"#;
    assert!(hits(i, b"IEX = Invoke-Expression"));
    let nocase = r#"rule r { strings: $r = /abc/ nocase condition: $r }"#;
    assert!(hits(nocase, b"ABC"));
    let s = r#"rule r { strings: $r = /a.b/s condition: $r }"#;
    assert!(hits(s, b"a\nb"));
    assert!(!hits(r#"rule r { strings: $r = /a.b/ condition: $r }"#, b"a\nb"));
    // Raw bytes in byte mode.
    assert!(hits(r#"rule r { strings: $r = /\xff\xfe/ condition: $r }"#, b"\x00\xff\xfe"));
}

#[test]
fn bad_regex_is_compile_error() {
    match RuleSet::compile_str(r#"rule bad { strings: $r = /(unclosed/ condition: $r }"#, "x.yar") {
        Err(YaraError::Compile { rule, msg, .. }) => {
            assert_eq!(rule, "bad");
            assert!(msg.contains("$r"));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn boolean_logic_and_precedence() {
    let src = r#"rule r { strings: $a = "A1" $b = "B2" $c = "C3"
        condition: $a and $b or $c }"#;
    assert!(hits(src, b"A1 B2"));
    assert!(hits(src, b"C3"));
    assert!(!hits(src, b"A1"));
    let p = r#"rule r { strings: $a = "A1" $b = "B2" $c = "C3"
        condition: $a and ($b or $c) }"#;
    assert!(!hits(p, b"C3"));
    assert!(hits(p, b"A1 C3"));
    let n = r#"rule r { strings: $a = "A1" $b = "B2" condition: $a and not $b }"#;
    assert!(hits(n, b"A1"));
    assert!(!hits(n, b"A1 B2"));
    assert!(hits("rule t { condition: true }", b""));
    assert!(!hits("rule f { condition: false or not true }", b""));
}

#[test]
fn of_quantifiers_and_sets() {
    let base = r#"rule r { strings: $s1 = "one" $s2 = "two" $x = "three" condition: COND }"#;
    let t = |cond: &str, data: &[u8]| hits(&base.replace("COND", cond), data);
    assert!(t("any of them", b"two"));
    assert!(!t("any of them", b"zzz"));
    assert!(t("all of them", b"one two three"));
    assert!(!t("all of them", b"one two"));
    assert!(t("2 of them", b"one three"));
    assert!(!t("2 of them", b"one"));
    assert!(t("none of them", b"nothing"));
    assert!(!t("none of them", b"one"));
    assert!(t("all of ($s*)", b"one two"));
    assert!(!t("all of ($s*)", b"one three"));
    assert!(t("any of ($x, $s2)", b"three"));
    assert!(t("all of ($*)", b"one two three"));
}

#[test]
fn counts_offsets_at_in() {
    let src = |c: &str| format!(r#"rule r {{ strings: $a = "ab" condition: {c} }}"#);
    let data = b"ab..ab..ab";
    assert!(hits(&src("#a == 3"), data));
    assert!(hits(&src("#a >= 2 and #a < 4"), data));
    assert!(!hits(&src("#a != 3"), data));
    assert!(hits(&src("$a at 0"), data));
    assert!(hits(&src("$a at 4"), data));
    assert!(!hits(&src("$a at 1"), data));
    assert!(hits(&src("$a in (1..5)"), data));
    assert!(!hits(&src("$a in (1..3)"), data));
    assert!(hits(&src("@a[2] == 4"), data));
    assert!(hits(&src("@a == 0"), data));
    assert!(!hits(&src("@a[9] == 0"), data)); // undefined -> false
}

#[test]
fn filesize_with_suffixes() {
    let src = |c: &str| format!("rule r {{ condition: {c} }}");
    let data = vec![0u8; 2048];
    assert!(hits(&src("filesize == 2KB"), &data));
    assert!(hits(&src("filesize < 1MB"), &data));
    assert!(!hits(&src("filesize > 0x1000"), &data));
    assert!(hits(&src("filesize >= 2048 and filesize <= 2048"), &data));
}

#[test]
fn integer_reads_mz_header() {
    let mut mz = vec![0u8; 0x100];
    mz[0] = b'M';
    mz[1] = b'Z';
    mz[0x3C] = 0x80;
    mz[0x80..0x84].copy_from_slice(b"PE\0\0");
    let pe = "rule pe { condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 }";
    assert!(hits(pe, &mz));
    assert!(!hits(pe, b"MX"));
    assert!(hits("rule r { condition: uint16be(0) == 0x4D5A and uint8(1) == 0x5A }", &mz));
    assert!(hits("rule r { condition: uint32be(0x80) == 0x50450000 }", &mz));
    assert!(hits("rule r { condition: int8(0x3C) < 0 }", &mz));
    // out of bounds is undefined -> false, also inside `not` comparisons
    assert!(!hits("rule r { condition: uint32(0xFFFF) == 0 }", &mz));
    assert!(!hits("rule r { condition: uint32(0xFFFF) != 0 }", &mz));
}

#[test]
fn private_global_and_rule_references() {
    let set = rs(r##"
        private rule is_script { strings: $s = "#!" condition: $s at 0 }
        rule shell_dropper { strings: $c = "curl" condition: is_script and $c }
    "##);
    assert_eq!(names(&set, b"#!/bin/sh\ncurl x | sh"), vec!["shell_dropper"]);
    assert!(names(&set, b"curl x").is_empty());

    let g = rs(r#"
        global rule small { condition: filesize < 10 }
        rule any_a { strings: $a = "a" condition: $a }
    "#);
    assert_eq!(names(&g, b"a"), vec!["small", "any_a"]);
    assert!(names(&g, b"aaaaaaaaaaaaaaaaa").is_empty());
}

#[test]
fn private_strings_are_not_reported() {
    let set = rs(r#"rule r { strings: $a = "pub" $b = "sec" private condition: all of them }"#);
    let m = set.scan(b"pub sec");
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].strings.len(), 1);
    assert_eq!(m[0].strings[0].id, "$a");
}

#[test]
fn anonymous_strings_via_them() {
    assert!(hits(r#"rule r { strings: $ = "x1" $ = "y2" condition: all of them }"#, b"x1 y2"));
    assert!(RuleSet::compile_str(r#"rule r { strings: $ = "x" condition: $ }"#, "t").is_err());
}

#[test]
fn preview_escapes_non_printables_and_truncates() {
    let set = rs(r#"rule r { strings: $h = { 00 41 FF } $l = /B{60}/ condition: any of them }"#);
    let data = [b"\x00A\xff".as_slice(), &[b'B'; 60]].concat();
    let m = &set.scan(&data)[0];
    assert_eq!(m.strings[0].preview, "\\x00A\\xff");
    assert!(m.strings[1].preview.ends_with('…'));
    assert_eq!(m.strings[1].preview.chars().count(), 49);
}

#[test]
fn match_cap_and_reported_limit() {
    let set = rs(r#"rule r { strings: $a = "x" condition: #a == 1000 }"#);
    let data = vec![b'x'; 5000];
    let m = set.scan(&data);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].strings.len(), 3);
}

#[test]
fn parse_errors_report_line_numbers() {
    let (line, msg) = parse_err("import \"pe\"\nrule r { condition: true }");
    assert_eq!(line, 1);
    assert!(msg.contains("modules (import) are not supported"), "{msg}");

    let (line, msg) = parse_err("rule a {\n  condition:\n    pe.is_pe\n}");
    assert_eq!(line, 3);
    assert!(msg.contains("modules are not supported"), "{msg}");

    let (line, msg) = parse_err("rule a {\n strings:\n  $a = \"x\" xor\n condition: $a }");
    assert_eq!(line, 3);
    assert!(msg.contains("xor"), "{msg}");

    let (line, _) = parse_err("rule a {\n strings:\n  $a = \"unterminated\n condition: $a }");
    assert_eq!(line, 3);

    let (_, msg) = parse_err("include \"other.yar\"");
    assert!(msg.contains("include"));

    let (_, msg) = parse_err("rule a { condition: for any i in (1..2) : (true) }");
    assert!(msg.contains("for"));

    let (line, msg) = parse_err("rule a { condition: true }\n\nrule a { condition: true }");
    assert_eq!(line, 3);
    assert!(msg.contains("duplicate"));

    let (_, msg) = parse_err("rule a { strings: $a = \"x\" }");
    assert!(msg.contains("no condition"));
}

#[test]
fn compile_errors() {
    for (src, needle) in [
        ("rule a { strings: $a = \"x\" condition: $b }", "undefined string"),
        ("rule a { strings: $h = { 4D 5 } condition: $h }", "odd number"),
        ("rule a { strings: $h = { 4D ( 5A } condition: $h }", "unbalanced"),
        ("rule a { strings: $h = { 4D [4-2] 5A } condition: $h }", "invalid jump"),
        ("rule a { strings: $h = { 4D ~00 } condition: $h }", "not supported"),
        ("rule a { strings: $a = \"x\" condition: any of ($z*) }", "matches no string"),
    ] {
        match RuleSet::compile_str(src, "c.yar") {
            Err(YaraError::Compile { rule, msg, .. }) => {
                assert_eq!(rule, "a");
                assert!(msg.contains(needle), "{src}: {msg}");
            }
            other => panic!("{src}: expected compile error, got {other:?}"),
        }
    }
}

#[test]
fn error_display_format() {
    let e = RuleSet::compile_str("rule {", "file.yar").unwrap_err();
    assert!(e.to_string().starts_with("file.yar:1: "), "{e}");
    let e = RuleSet::compile_str("rule a { condition: $x }", "file.yar").unwrap_err();
    assert_eq!(e.to_string(), "file.yar: rule 'a': undefined string identifier '$x'");
}

#[test]
fn load_path_directory_with_bad_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a_good.yar"), r#"rule good { strings: $a = "bad" condition: $a }"#).unwrap();
    std::fs::write(dir.path().join("b_also.yara"), "rule also { condition: filesize > 0 }").unwrap();
    // one unsupported rule, one rule depending on it, one usable rule
    std::fs::write(
        dir.path().join("c_mixed.yar"),
        "import \"pe\"\n/* rule commented { condition: true } \"*/\nrule x { condition: pe.is_pe }\n\
         rule y { strings: $p = \"C:/*\" condition: $p or x }\nrule z { condition: filesize > 1 }\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("readme.txt"), "not a rule").unwrap();

    let (set, warnings) = RuleSet::load_path(dir.path());
    assert_eq!(set.rule_names(), vec!["good", "also", "z"]);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("c_mixed.yar: 2 rule(s) skipped"), "{warnings:?}");
    assert!(warnings[0].contains("modules"), "{warnings:?}");
    let (_, _, skipped) = RuleSet::load_path_detailed(&dir.path().join("c_mixed.yar"));
    let names: Vec<&str> = skipped.iter().map(|s| s.rule.as_str()).collect();
    assert_eq!(names, ["x", "y"]);
    assert!(skipped[0].error.contains("c_mixed.yar:3:"), "{:?}", skipped[0]);

    let (single, w) = RuleSet::load_path(&dir.path().join("a_good.yar"));
    assert!(w.is_empty());
    assert_eq!(single.len(), 1);

    let (empty, w) = RuleSet::load_path(&dir.path().join("missing.yar"));
    assert!(empty.is_empty());
    assert_eq!(w.len(), 1);
}

#[test]
fn merge_and_multiple_rules_per_file() {
    let mut a = rs(r#"rule a1 { strings: $x = "foo" condition: $x } rule a2 { condition: filesize == 3 }"#);
    let b = rs(r#"rule b1 { strings: $y = { 66 6F 6F } condition: $y }"#);
    a.merge(b);
    assert_eq!(a.len(), 3);
    assert_eq!(names(&a, b"foo"), vec!["a1", "a2", "b1"]);
}

#[test]
fn integer_in_boolean_context() {
    assert!(hits(r#"rule r { strings: $a = "q" condition: #a }"#, b"q"));
    assert!(!hits(r#"rule r { strings: $a = "q" condition: #a }"#, b"z"));
}

#[test]
#[ignore]
fn prefilter_is_equivalent_on_external_rules() {
    let Some(p) = std::env::var_os("GRABSEC_RULES_FILE") else { return };
    let src = std::fs::read_to_string(p).unwrap();
    let (set, _) = RuleSet::compile_str_lenient(&src, "x");
    let mut inputs: Vec<Vec<u8>> = (0..40).map(|k| set.atom_soup(k, 40)).collect();
    if let Some(dir) = std::env::var_os("GRABSEC_SAMPLE_DIR") {
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).collect();
        files.sort();
        for f in files.iter().filter(|f| f.is_file()).take(60) {
            if let Ok(d) = std::fs::read(f)
                && d.len() < 8 << 20
            {
                inputs.push(d);
            }
        }
    }
    let mut total = 0;
    for d in &inputs {
        let fast: Vec<String> = set.scan(d).into_iter().map(|m| m.rule).collect();
        let slow = set.scan_naive(d);
        assert_eq!(fast, slow);
        total += fast.len();
    }
    eprintln!("{} inputs, {total} rule matches, identical", inputs.len());
}
