//! Readers for abuse.ch CSV exports (MalwareBazaar, ThreatFox).
//!
//! Both feeds start with a comment block whose last line is the quoted CSV
//! header, e.g. `# "first_seen_utc","sha256_hash",…`. Rows are quoted CSV
//! with `", "` between fields; file names may contain commas and spaces,
//! so the rows are split by a real CSV tokenizer, not by separators.
//! Data stays offline: GrabSEC only reads files the user downloaded.

use std::net::{IpAddr, SocketAddr};

/// A recognised feed layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    /// MalwareBazaar sample export (`sha256_hash`, `signature`, …).
    MalwareBazaar,
    /// ThreatFox IOC export (`ioc_value`, `ioc_type`, …).
    ThreatFox,
}

impl Feed {
    pub fn label(self) -> &'static str {
        match self {
            Feed::MalwareBazaar => "MalwareBazaar",
            Feed::ThreatFox => "ThreatFox",
        }
    }
}

/// Column layout of a feed, from its header line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedHeader {
    pub feed: Feed,
    columns: Vec<String>,
}

impl FeedHeader {
    /// Detect a feed from a header comment line (`# "a","b",…`).
    pub fn detect(line: &str) -> Option<FeedHeader> {
        let rest = line.trim().strip_prefix('#')?.trim();
        if !rest.starts_with('"') {
            return None;
        }
        let columns = split_csv(rest);
        let has = |c: &str| columns.iter().any(|x| x == c);
        let feed = if has("sha256_hash") && has("signature") {
            Feed::MalwareBazaar
        } else if has("ioc_value") && has("ioc_type") {
            Feed::ThreatFox
        } else {
            return None;
        };
        Some(FeedHeader { feed, columns })
    }

    fn get<'a>(&self, row: &'a [String], col: &str) -> Option<&'a str> {
        let i = self.columns.iter().position(|c| c == col)?;
        row.get(i).map(String::as_str).map(str::trim).filter(|v| !v.is_empty() && *v != "n/a" && *v != "None")
    }

    /// Hash and threat name of a row, if the row carries a file hash.
    pub fn hash_entry(&self, line: &str) -> Option<(String, String)> {
        let row = split_csv(line);
        match self.feed {
            Feed::MalwareBazaar => {
                let hash = self.get(&row, "sha256_hash")?.to_string();
                let family = self.get(&row, "signature").unwrap_or("unknown family");
                let kind = self.get(&row, "file_type_guess").unwrap_or("?");
                Some((hash, format!("{family} (MalwareBazaar, {kind})")))
            }
            Feed::ThreatFox => {
                let ty = self.get(&row, "ioc_type")?;
                if !matches!(ty, "sha256_hash" | "sha1_hash" | "md5_hash") {
                    return None;
                }
                Some((self.get(&row, "ioc_value")?.to_string(), self.threat_name(&row)))
            }
        }
    }

    /// IP indicator of a ThreatFox `ip:port` row, with a description.
    pub fn ip_entry(&self, line: &str) -> Option<(IpAddr, String)> {
        if self.feed != Feed::ThreatFox {
            return None;
        }
        let row = split_csv(line);
        if self.get(&row, "ioc_type")? != "ip:port" {
            return None;
        }
        let value = self.get(&row, "ioc_value")?;
        let (ip, port) = match value.parse::<SocketAddr>() {
            Ok(sa) => (sa.ip(), Some(sa.port())),
            Err(_) => (value.parse::<IpAddr>().ok()?, None),
        };
        let mut why = self.threat_name(&row);
        if let Some(p) = port {
            why.push_str(&format!(", port {p}"));
        }
        if let Some(c) = self.get(&row, "confidence_level") {
            why.push_str(&format!(", confidence {c}%"));
        }
        Some((ip, why))
    }

    fn threat_name(&self, row: &[String]) -> String {
        let family = self.get(row, "malware_printable").unwrap_or("unknown malware");
        match self.get(row, "threat_type") {
            Some(t) => format!("{family} {t} (ThreatFox)"),
            None => format!("{family} (ThreatFox)"),
        }
    }
}

/// Split one CSV line: quoted fields (`""` escapes a quote), commas as
/// separators, whitespace around fields ignored.
pub fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut quoted = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
            quoted = true;
            cur.clear();
        } else if c == ',' {
            out.push(if quoted { std::mem::take(&mut cur) } else { std::mem::take(&mut cur).trim().to_string() });
            quoted = false;
        } else if !quoted {
            cur.push(c);
        }
    }
    out.push(if quoted { cur } else { cur.trim().to_string() });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAZAAR_HEADER: &str = r#"# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh""#;
    const FOX_HEADER: &str = r#"# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter""#;

    #[test]
    fn csv_splitting() {
        assert_eq!(split_csv(r#""a", "b, c", "d ""q""""#), ["a", "b, c", r#"d "q""#]);
        assert_eq!(split_csv("x, y ,z"), ["x", "y", "z"]);
        assert_eq!(split_csv(r#""", "e""#), ["", "e"]);
    }

    #[test]
    fn malwarebazaar_rows() {
        let h = FeedHeader::detect(BAZAAR_HEADER).unwrap();
        assert_eq!(h.feed, Feed::MalwareBazaar);
        let row = r#""2026-12-17 10:00:00", "053ca8ebe332ca02e620f9e8a208c80dc34c489e21b8c64348c205edb45fc695", "c58bc5ad0234b1dcf3e4fff45a6d6be8", "f5f6cbe894e568b4f10792d99a06243ede65c25a", "someone", "a, b c.elf", "elf", "application/x-executable", "Mirai", "n/a", "n/a", "n/a", "", """#;
        let (hash, name) = h.hash_entry(row).unwrap();
        assert_eq!(hash, "053ca8ebe332ca02e620f9e8a208c80dc34c489e21b8c64348c205edb45fc695");
        assert_eq!(name, "Mirai (MalwareBazaar, elf)");
        let unknown = row.replace("\"Mirai\"", "\"n/a\"");
        assert_eq!(h.hash_entry(&unknown).unwrap().1, "unknown family (MalwareBazaar, elf)");
        assert!(h.ip_entry(row).is_none());
    }

    #[test]
    fn threatfox_rows() {
        let h = FeedHeader::detect(FOX_HEADER).unwrap();
        assert_eq!(h.feed, Feed::ThreatFox);
        let ip = r#""2026-12-17 11:05:34", "2102399", "198.51.100.7:8187", "ip:port", "botnet_cc", "win.vidar", "None", "Vidar", "", "100", "False", "None", "vidar", "0", "x""#;
        let (addr, why) = h.ip_entry(ip).unwrap();
        assert_eq!(addr, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(why, "Vidar botnet_cc (ThreatFox), port 8187, confidence 100%");
        assert!(h.hash_entry(ip).is_none());
        let v6 = ip.replace("198.51.100.7:8187", "[2001:db8::1]:443");
        assert_eq!(h.ip_entry(&v6).unwrap().0, "2001:db8::1".parse::<IpAddr>().unwrap());
        let hash = ip
            .replace("198.51.100.7:8187", &"ab".repeat(32))
            .replace("ip:port", "sha256_hash")
            .replace("botnet_cc", "payload");
        assert_eq!(h.hash_entry(&hash).unwrap(), ("ab".repeat(32), "Vidar payload (ThreatFox)".into()));
        let domain = ip.replace("198.51.100.7:8187", "evil.example").replace("ip:port", "domain");
        assert!(h.ip_entry(&domain).is_none() && h.hash_entry(&domain).is_none());
    }

    #[test]
    fn plain_comments_are_not_headers() {
        assert!(FeedHeader::detect("# just a comment").is_none());
        assert!(FeedHeader::detect(r#"# "a","b""#).is_none());
        assert!(FeedHeader::detect(BAZAAR_HEADER.trim_start_matches("# ")).is_none());
    }
}
