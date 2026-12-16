//! Pure parsers for Windows data formats.
//!
//! Kept free of any Win32 calls and compiled on every platform, so the
//! byte-level decoding used by the Windows collectors (registry values,
//! IP Helper tables, scheduled-task XML) is unit-tested on every CI runner.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use grabsec_core::platform::{SignatureState, SocketInfo, SocketProto, SocketState};

// ---- registry values ------------------------------------------------------

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

/// A decoded registry value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Str(String),
    ExpandStr(String),
    MultiStr(Vec<String>),
    Dword(u32),
    Qword(u64),
    /// Binary data: only the length is kept.
    Binary(usize),
    /// Any other type (type id, length).
    Other(u32, usize),
}

impl RegValue {
    /// Human readable representation.
    pub fn as_string(&self) -> String {
        match self {
            RegValue::Str(s) | RegValue::ExpandStr(s) => s.clone(),
            RegValue::MultiStr(v) => v.join(" | "),
            RegValue::Dword(d) => d.to_string(),
            RegValue::Qword(q) => q.to_string(),
            RegValue::Binary(n) => format!("<binary, {n} bytes>"),
            RegValue::Other(t, n) => format!("<type {t}, {n} bytes>"),
        }
    }

    /// Numeric interpretation (DWORD/QWORD, or a string holding a number).
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            RegValue::Dword(d) => Some(*d),
            RegValue::Qword(q) => u32::try_from(*q).ok(),
            RegValue::Str(s) | RegValue::ExpandStr(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn is_empty_string(&self) -> bool {
        match self {
            RegValue::Str(s) | RegValue::ExpandStr(s) => s.trim().is_empty(),
            RegValue::MultiStr(v) => v.iter().all(|s| s.trim().is_empty()),
            _ => false,
        }
    }
}

/// Decode UTF-16LE bytes, stopping at the first NUL.
pub fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> =
        bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Decode raw registry data of the given type.
pub fn decode_reg_value(ty: u32, data: &[u8]) -> RegValue {
    match ty {
        REG_SZ => RegValue::Str(utf16le_to_string(data)),
        REG_EXPAND_SZ => RegValue::ExpandStr(utf16le_to_string(data)),
        REG_MULTI_SZ => {
            let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            RegValue::MultiStr(
                units.split(|u| *u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect(),
            )
        }
        REG_DWORD if data.len() >= 4 => RegValue::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]])),
        REG_QWORD if data.len() >= 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[..8]);
            RegValue::Qword(u64::from_le_bytes(b))
        }
        REG_BINARY => RegValue::Binary(data.len()),
        other => RegValue::Other(other, data.len()),
    }
}

/// Expand `%VAR%` references using `lookup` (case-insensitive names are the
/// caller's responsibility). Unknown variables are left untouched.
pub fn expand_env(s: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match lookup(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Name of a service `Start` value.
pub fn service_start_name(start: u32) -> &'static str {
    match start {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "demand",
        4 => "disabled",
        _ => "unknown",
    }
}

// ---- IP Helper tables -----------------------------------------------------

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Ports are stored in network byte order in the low 16 bits of a DWORD.
pub fn port_from_dword_bytes(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

/// IPv4 addresses are stored in network byte order: memory bytes = octets.
pub fn ipv4_from_bytes(b: &[u8], off: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[off], b[off + 1], b[off + 2], b[off + 3])
}

fn ipv6_from_bytes(b: &[u8], off: usize) -> Ipv6Addr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[off..off + 16]);
    Ipv6Addr::from(a)
}

/// `MIB_TCP_STATE` to the normalised state.
pub fn mib_tcp_state(st: u32) -> SocketState {
    match st {
        2 => SocketState::Listen,
        5 => SocketState::Established,
        1 => SocketState::Other("closed".into()),
        3 => SocketState::Other("syn-sent".into()),
        4 => SocketState::Other("syn-recv".into()),
        6 => SocketState::Other("fin-wait1".into()),
        7 => SocketState::Other("fin-wait2".into()),
        8 => SocketState::Other("close-wait".into()),
        9 => SocketState::Other("closing".into()),
        10 => SocketState::Other("last-ack".into()),
        11 => SocketState::Other("time-wait".into()),
        12 => SocketState::Other("delete-tcb".into()),
        n => SocketState::Other(format!("state-{n}")),
    }
}

/// Which IP Helper table a buffer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpTable {
    /// `MIB_TCPTABLE_OWNER_PID`
    Tcp4,
    /// `MIB_TCP6TABLE_OWNER_PID`
    Tcp6,
    /// `MIB_UDPTABLE_OWNER_PID`
    Udp4,
    /// `MIB_UDP6TABLE_OWNER_PID`
    Udp6,
}

impl IpTable {
    /// Size of one row in bytes.
    pub fn row_size(self) -> usize {
        match self {
            IpTable::Tcp4 => 24, // 6 DWORDs
            IpTable::Tcp6 => 56, // 16+4+4+16+4+4+4+4
            IpTable::Udp4 => 12, // 3 DWORDs
            IpTable::Udp6 => 28, // 16+4+4+4
        }
    }
}

/// Parse a table buffer as returned by `GetExtendedTcpTable` /
/// `GetExtendedUdpTable` (`dwNumEntries` followed by the rows). The buffer
/// is read byte-wise, so no alignment assumptions are needed.
pub fn parse_ip_table(buf: &[u8], table: IpTable) -> Vec<SocketInfo> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let n = rd_u32(buf, 0) as usize;
    let rs = table.row_size();
    // Rows start after dwNumEntries; all row types are DWORD aligned.
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let off = 4 + i * rs;
        if off + rs > buf.len() {
            break;
        }
        let r = &buf[off..off + rs];
        let s = match table {
            IpTable::Tcp4 => SocketInfo {
                proto: SocketProto::Tcp,
                local: Some(SocketAddr::new(IpAddr::V4(ipv4_from_bytes(r, 4)), port_from_dword_bytes(r, 8))),
                remote: Some(SocketAddr::new(IpAddr::V4(ipv4_from_bytes(r, 12)), port_from_dword_bytes(r, 16))),
                state: mib_tcp_state(rd_u32(r, 0)),
                pid: Some(rd_u32(r, 20)),
                process_name: None,
                inode: None,
            },
            IpTable::Tcp6 => SocketInfo {
                proto: SocketProto::Tcp,
                local: Some(SocketAddr::new(IpAddr::V6(ipv6_from_bytes(r, 0)), port_from_dword_bytes(r, 20))),
                remote: Some(SocketAddr::new(IpAddr::V6(ipv6_from_bytes(r, 24)), port_from_dword_bytes(r, 44))),
                state: mib_tcp_state(rd_u32(r, 48)),
                pid: Some(rd_u32(r, 52)),
                process_name: None,
                inode: None,
            },
            IpTable::Udp4 => SocketInfo {
                proto: SocketProto::Udp,
                local: Some(SocketAddr::new(IpAddr::V4(ipv4_from_bytes(r, 0)), port_from_dword_bytes(r, 4))),
                remote: None,
                state: SocketState::Stateless,
                pid: Some(rd_u32(r, 8)),
                process_name: None,
                inode: None,
            },
            IpTable::Udp6 => SocketInfo {
                proto: SocketProto::Udp,
                local: Some(SocketAddr::new(IpAddr::V6(ipv6_from_bytes(r, 0)), port_from_dword_bytes(r, 20))),
                remote: None,
                state: SocketState::Stateless,
                pid: Some(rd_u32(r, 24)),
                process_name: None,
                inode: None,
            },
        };
        out.push(s);
    }
    out
}

// ---- scheduled tasks ------------------------------------------------------

/// Decode a task XML file: UTF-16LE (with or without BOM) or UTF-8.
pub fn decode_text_file(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16le_lossy_all(rest);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if bytes.len() >= 2 && bytes[1] == 0 && bytes[0] != 0 {
        return utf16le_lossy_all(bytes);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn utf16le_lossy_all(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].trim())
}

/// Extract the actions of a Task Scheduler XML definition: one string per
/// `<Exec>` action (`command arguments`) and `com-handler {CLSID}` for
/// `<ComHandler>` actions.
pub fn task_actions(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (open, close) in [("<Exec>", "</Exec>"), ("<ComHandler>", "</ComHandler>")] {
        let mut rest = xml;
        while let Some(s) = rest.find(open) {
            let after = &rest[s + open.len()..];
            let Some(e) = after.find(close) else { break };
            let block = &after[..e];
            if open == "<Exec>" {
                if let Some(cmd) = tag_text(block, "Command") {
                    let mut action = xml_unescape(cmd);
                    if let Some(args) = tag_text(block, "Arguments").filter(|a| !a.is_empty()) {
                        action.push(' ');
                        action.push_str(&xml_unescape(args));
                    }
                    out.push(action);
                }
            } else if let Some(clsid) = tag_text(block, "ClassId") {
                out.push(format!("com-handler {}", xml_unescape(clsid)));
            }
            rest = &after[e + close.len()..];
        }
    }
    out
}

/// Normalise a memory protection value for classification (strip the
/// PAGE_GUARD / NOCACHE / WRITECOMBINE modifiers).
pub fn base_protection(protect: u32) -> u32 {
    protect & 0xFF
}

/// True for PAGE_EXECUTE* protections.
pub fn is_executable(protect: u32) -> bool {
    matches!(base_protection(protect), 0x10 | 0x20 | 0x40 | 0x80)
}

/// True for writable *and* executable protections (RWX / execute-writecopy).
pub fn is_write_exec(protect: u32) -> bool {
    matches!(base_protection(protect), 0x40 | 0x80)
}

// ---- WinVerifyTrust status codes ------------------------------------------

/// Map a WinVerifyTrust result to a signature verdict and a readable name.
pub fn classify_trust_status(code: i32) -> (SignatureState, &'static str) {
    use SignatureState::*;
    match code as u32 {
        0 => (Valid, "ERROR_SUCCESS"),
        0x800B_0100 => (Unsigned, "TRUST_E_NOSIGNATURE"),
        0x800B_0003 => (Unsigned, "TRUST_E_SUBJECT_FORM_UNKNOWN"),
        0x800B_0001 => (Unsigned, "TRUST_E_PROVIDER_UNKNOWN"),
        0x8009_6010 => (Invalid, "TRUST_E_BAD_DIGEST"),
        0x8009_6004 => (Invalid, "TRUST_E_CERT_SIGNATURE"),
        0x8009_200D => (Invalid, "CRYPT_E_NO_MATCH"),
        0x8009_6019 => (Invalid, "TRUST_E_BASIC_CONSTRAINTS"),
        0x800B_0109 => (Untrusted, "CERT_E_UNTRUSTEDROOT"),
        0x800B_010A => (Untrusted, "CERT_E_CHAINING"),
        0x800B_0101 => (Untrusted, "CERT_E_EXPIRED"),
        0x800B_010C => (Untrusted, "CERT_E_REVOKED"),
        0x8009_2010 => (Untrusted, "CRYPT_E_REVOKED"),
        0x800B_0111 => (Untrusted, "TRUST_E_EXPLICIT_DISTRUST"),
        0x800B_0110 => (Untrusted, "CERT_E_WRONG_USAGE"),
        0x800B_010D => (Untrusted, "CERT_E_UNTRUSTEDTESTROOT"),
        0x800B_0112 => (Untrusted, "CERT_E_UNTRUSTEDCA"),
        0x8009_2026 => (Unknown, "CRYPT_E_SECURITY_SETTINGS"),
        0x800B_010B => (Unknown, "TRUST_E_FAIL"),
        _ => (Unknown, "unexpected status"),
    }
}

/// `0x800B0100 TRUST_E_NOSIGNATURE`
pub fn trust_status_text(code: i32) -> String {
    format!("0x{:08X} {}", code as u32, classify_trust_status(code).1)
}

/// Upper-case hex of a file hash: the member tag of catalog entries.
pub fn catalog_member_tag(hash: &[u8]) -> String {
    hash.iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn reg_value_decoding() {
        let mut sz = utf16("C:\\evil.exe");
        sz.extend([0, 0]);
        assert_eq!(decode_reg_value(REG_SZ, &sz), RegValue::Str("C:\\evil.exe".into()));
        assert_eq!(decode_reg_value(REG_DWORD, &1u32.to_le_bytes()).as_u32(), Some(1));
        assert_eq!(decode_reg_value(REG_QWORD, &7u64.to_le_bytes()), RegValue::Qword(7));
        let mut multi = utf16("a");
        multi.extend([0, 0]);
        multi.extend(utf16("bc"));
        multi.extend([0, 0, 0, 0]);
        assert_eq!(decode_reg_value(REG_MULTI_SZ, &multi), RegValue::MultiStr(vec!["a".into(), "bc".into()]));
        assert_eq!(decode_reg_value(REG_BINARY, &[1, 2, 3]).as_string(), "<binary, 3 bytes>");
        assert_eq!(RegValue::Str(" 0 ".into()).as_u32(), Some(0));
        assert!(RegValue::Str("  ".into()).is_empty_string());
        // truncated DWORD falls through to Other
        assert_eq!(decode_reg_value(REG_DWORD, &[1]), RegValue::Other(REG_DWORD, 1));
    }

    #[test]
    fn env_expansion() {
        let look = |n: &str| match n.to_ascii_uppercase().as_str() {
            "SYSTEMROOT" => Some("C:\\Windows".to_string()),
            _ => None,
        };
        assert_eq!(
            expand_env("%SystemRoot%\\system32\\svchost.exe -k x", look),
            "C:\\Windows\\system32\\svchost.exe -k x"
        );
        assert_eq!(expand_env("%NOPE%\\a", look), "%NOPE%\\a");
        assert_eq!(expand_env("100% sure", look), "100% sure");
    }

    #[test]
    fn tcp4_table() {
        let mut b = Vec::new();
        b.extend(1u32.to_ne_bytes());
        b.extend(2u32.to_ne_bytes()); // LISTEN
        b.extend([0, 0, 0, 0]); // 0.0.0.0
        b.extend([0x11, 0x5C, 0, 0]); // port 4444 in network order
        b.extend([10, 0, 0, 1]);
        b.extend([0, 80, 0, 0]);
        b.extend(1234u32.to_ne_bytes());
        let v = parse_ip_table(&b, IpTable::Tcp4);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].local, Some("0.0.0.0:4444".parse().unwrap()));
        assert_eq!(v[0].remote, Some("10.0.0.1:80".parse().unwrap()));
        assert_eq!(v[0].state, SocketState::Listen);
        assert_eq!(v[0].pid, Some(1234));
        assert!(v[0].is_listening() && v[0].is_wildcard_bound());
    }

    #[test]
    fn udp6_table_and_truncation() {
        let mut b = Vec::new();
        b.extend(2u32.to_ne_bytes()); // claims 2 rows, only 1 present
        let mut addr = [0u8; 16];
        addr[15] = 1; // ::1
        b.extend(addr);
        b.extend(0u32.to_ne_bytes()); // scope
        b.extend([0x00, 0x35, 0, 0]); // port 53
        b.extend(88u32.to_ne_bytes());
        let v = parse_ip_table(&b, IpTable::Udp6);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].local, Some("[::1]:53".parse().unwrap()));
        assert_eq!(v[0].pid, Some(88));
        assert!(parse_ip_table(&[1, 0], IpTable::Tcp4).is_empty());
    }

    #[test]
    fn scheduled_task_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task><Actions Context="Author">
  <Exec><Command>powershell.exe</Command><Arguments>-nop -w hidden -enc SQBFAFgA &amp; x</Arguments></Exec>
  <Exec><Command>"C:\Program Files\App\upd.exe"</Command></Exec>
  <ComHandler><ClassId>{0000-1111}</ClassId></ComHandler>
</Actions></Task>"#;
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(utf16(xml));
        let text = decode_text_file(&bytes);
        let actions = task_actions(&text);
        assert_eq!(
            actions,
            vec![
                "powershell.exe -nop -w hidden -enc SQBFAFgA & x".to_string(),
                "\"C:\\Program Files\\App\\upd.exe\"".to_string(),
                "com-handler {0000-1111}".to_string(),
            ]
        );
        assert_eq!(decode_text_file(b"<a/>"), "<a/>");
        assert_eq!(decode_text_file(&utf16("<a/>")), "<a/>");
    }

    #[test]
    fn protections() {
        assert!(is_write_exec(0x40));
        assert!(is_write_exec(0x40 | 0x100)); // with PAGE_GUARD
        assert!(!is_write_exec(0x20));
        assert!(is_executable(0x20));
        assert!(!is_executable(0x04));
    }

    #[test]
    fn service_start_names() {
        assert_eq!(service_start_name(2), "auto");
        assert_eq!(service_start_name(9), "unknown");
    }

    #[test]
    fn trust_status_mapping() {
        assert_eq!(classify_trust_status(0).0, SignatureState::Valid);
        assert_eq!(classify_trust_status(0x800B_0100_u32 as i32).0, SignatureState::Unsigned);
        assert_eq!(classify_trust_status(0x8009_6010_u32 as i32).0, SignatureState::Invalid);
        assert_eq!(classify_trust_status(0x800B_0109_u32 as i32).0, SignatureState::Untrusted);
        assert_eq!(classify_trust_status(0x1234).0, SignatureState::Unknown);
        assert_eq!(trust_status_text(0x800B_0100_u32 as i32), "0x800B0100 TRUST_E_NOSIGNATURE");
        assert_eq!(catalog_member_tag(&[0x0a, 0xff, 0x10]), "0AFF10");
    }
}
