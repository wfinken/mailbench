//! Small text helpers shared by the message and domain tools.
use mailparse::{MailHeaderMap, ParsedMail};
use std::net::IpAddr;

/// Compiles a pattern once per call site.
#[macro_export]
macro_rules! pattern {
    ($text:expr) => {{
        static PATTERN: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($text).expect("valid pattern"));
        &*PATTERN
    }};
}

/// The registrable domain, using the Public Suffix List: mail.example.co.uk gives example.co.uk.
pub fn org_domain(domain: &str) -> String {
    let name = domain.trim().trim_matches('.').to_ascii_lowercase();
    psl::domain_str(&name).unwrap_or(&name).to_string()
}
pub fn same_org(a: &str, b: &str) -> bool {
    !a.is_empty() && org_domain(a) == org_domain(b)
}
pub fn domain_of(address: &str) -> &str {
    address
        .rsplit_once('@')
        .map(|(_, d)| d.trim_matches(['>', ' ', '.']))
        .unwrap_or("")
}
pub fn parse(raw: &[u8]) -> anyhow::Result<ParsedMail<'_>> {
    Ok(mailparse::parse_mail(raw)?)
}
/// Every address in a header, as (display name, address).
pub fn addresses(mail: &ParsedMail<'_>, header: &str) -> Vec<(String, String)> {
    use mailparse::MailAddr;
    let mut out = vec![];
    for value in mail.headers.get_all_headers(header) {
        let Ok(list) = mailparse::addrparse_header(value) else {
            continue;
        };
        for entry in list.iter() {
            match entry {
                MailAddr::Single(s) => {
                    out.push((s.display_name.clone().unwrap_or_default(), s.addr.clone()))
                }
                MailAddr::Group(g) => out.extend(
                    g.addrs
                        .iter()
                        .map(|s| (s.display_name.clone().unwrap_or_default(), s.addr.clone())),
                ),
            }
        }
    }
    out
}
/// All parts of a message, depth first, including the message itself.
pub fn parts<'a, 'b>(mail: &'b ParsedMail<'a>) -> Vec<&'b ParsedMail<'a>> {
    let mut out = vec![mail];
    for part in &mail.subparts {
        out.extend(parts(part));
    }
    out
}
pub fn file_name(part: &ParsedMail<'_>) -> Option<String> {
    let disposition = part.get_content_disposition();
    disposition
        .params
        .get("filename")
        .or_else(|| part.ctype.params.get("name"))
        .cloned()
}
/// Addresses that never cross the public internet, or exist only for documentation.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}
pub fn duration(seconds: i64) -> String {
    let s = seconds.abs();
    let text = match s {
        0..=119 => format!("{s} s"),
        120..=7199 => format!("{} min", s / 60),
        7200..=172_799 => format!("{} h", s / 3600),
        _ => format!("{} days", s / 86400),
    };
    if seconds < 0 {
        format!("-{text}")
    } else {
        text
    }
}
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
/// Header block and body, split at the first blank line. Handles both CRLF and LF files.
pub fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    let mut start = 0;
    while let Some(length) = raw[start..].iter().position(|b| *b == b'\n') {
        let line = &raw[start..start + length];
        let next = start + length + 1;
        if line.is_empty() || line == b"\r" {
            return (&raw[..start], &raw[next..]);
        }
        start = next;
    }
    (raw, &[])
}
/// Header fields in order, still folded, as (name, raw value).
pub fn raw_headers(raw: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    for line in String::from_utf8_lossy(split_message(raw).0).lines() {
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = out.last_mut() {
                value.push_str("\r\n");
                value.push_str(line);
            }
        } else if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_string(), value.trim_start().to_string()));
        }
    }
    out
}
pub fn unfold(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}
pub fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let next = (previous + usize::from(x != *y))
                .min(row[j] + 1)
                .min(row[j + 1] + 1);
            previous = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_registrable_domains() {
        assert_eq!(org_domain("a.b.Example.co.uk."), "example.co.uk");
        assert!(same_org("mail.example.com", "example.com"));
        assert!(!same_org("example.com", "example.net"));
        assert!(!same_org("", ""));
    }
    #[test]
    fn splits_both_line_endings() {
        assert_eq!(split_message(b"A: b\n\nhi"), (&b"A: b\n"[..], &b"hi"[..]));
        assert_eq!(split_message(b"A: b\r\n\r\nhi").1, b"hi");
        assert_eq!(raw_headers(b"A: b\n c\nD: e\n\n")[0].1, "b\r\n c");
    }
    #[test]
    fn measures_typos() {
        assert_eq!(edit_distance("paypal", "paypa1"), 1);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("", "ab"), 2);
    }
}
