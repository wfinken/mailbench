//! Makes a copy of a message that's safer to share: structure stays, people and content go.
use crate::{pattern, text::*, Finding, Status};
use regex::Captures;
use std::{collections::HashMap, net::IpAddr};

/// Headers that keep their meaning once names, addresses and hosts are replaced. Any other value
/// is removed, because unknown headers often carry encoded addresses or account numbers.
const KEPT: &[&str] = &[
    "received",
    "from",
    "to",
    "cc",
    "bcc",
    "sender",
    "reply-to",
    "return-path",
    "delivered-to",
    "date",
    "message-id",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "content-disposition",
    "authentication-results",
    "arc-authentication-results",
    "received-spf",
    "list-id",
    "precedence",
    "auto-submitted",
    "resent-from",
    "resent-to",
    "resent-date",
];
const SIGNATURES: &[&str] = &["dkim-signature", "arc-seal", "arc-message-signature"];
const PEOPLE: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "sender",
    "reply-to",
    "resent-from",
    "resent-to",
    "delivered-to",
    "return-path",
];

#[derive(Default)]
struct Names {
    people: HashMap<String, usize>,
    domains: HashMap<String, usize>,
    hosts: HashMap<String, usize>,
    ips: HashMap<IpAddr, usize>,
}
fn number<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, key: K) -> usize {
    let next = map.len() + 1;
    *map.entry(key).or_insert(next)
}
impl Names {
    /// Related domains stay related: hosts in one organization share a replacement domain.
    fn domain(&mut self, name: &str) -> String {
        let name = name.trim_matches('.').to_lowercase();
        let org = org_domain(&name);
        let n = number(&mut self.domains, org.clone());
        if name == org {
            format!("domain{n}.example")
        } else {
            format!("host{}.domain{n}.example", number(&mut self.hosts, name))
        }
    }
    fn address(&mut self, address: &str) -> String {
        let n = number(&mut self.people, address.to_lowercase());
        format!("person{n}@{}", self.domain(domain_of(address)))
    }
    fn ip(&mut self, ip: IpAddr) -> String {
        if is_private(ip) {
            return if ip.is_ipv4() {
                "10.0.0.1".into()
            } else {
                "fd00::1".into()
            };
        }
        let n = number(&mut self.ips, ip);
        if ip.is_ipv4() {
            format!("203.0.113.{}", n % 255)
        } else {
            format!("2001:db8::{n:x}")
        }
    }
    fn text(&mut self, value: &str) -> String {
        // One pass, so a replacement is never replaced again.
        pattern!(r"(?i)[^\s<>@:;,()\[\]=\x22]+@(?:[\p{L}\p{N}-]+\.)*[\p{L}\p{N}-]+|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f.]*|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(?:[\p{L}\p{N}_-]+\.)+\p{L}[\p{L}\p{N}-]+\b")
            .replace_all(value, |c: &Captures| {
                let found = &c[0];
                if found.contains('@') {
                    self.address(found)
                } else if let Ok(ip) = found.trim_end_matches('.').parse() {
                    self.ip(ip)
                } else if found.contains(':') || matches!(found, "header.d" | "header.i" | "header.from" | "header.s" | "header.b" | "smtp.mailfrom" | "smtp.helo" | "smtp.remote-ip" | "policy.dmarc") {
                    found.to_string()
                } else {
                    self.domain(found)
                }
            })
            .into_owned()
    }
}
fn header(name: &str, value: &str, names: &mut Names) -> String {
    let key = name.to_ascii_lowercase();
    let value = unfold(value);
    if PEOPLE.contains(&key.as_str()) {
        let list: Vec<String> = pattern!(r"[^\s<>,;:\x22]+@[^\s<>,;:\x22]+")
            .find_iter(&value)
            .map(|m| names.address(m.as_str()))
            .map(|a| format!("<{a}>"))
            .collect();
        return if list.is_empty() {
            "<>".into()
        } else {
            list.join(", ")
        };
    }
    if key == "subject" {
        return "[subject removed]".into();
    }
    if SIGNATURES.contains(&key.as_str()) {
        return pattern!(r"\s*([a-z]+)\s*=\s*([^;]*)")
            .captures_iter(&value)
            .map(|c| match &c[1] {
                "d" => format!("d={}", names.domain(c[2].trim())),
                "b" | "bh" | "i" | "s" | "z"
                    if &c[1] != "i" || !c[2].trim().bytes().all(|b| b.is_ascii_digit()) =>
                {
                    format!("{}=removed", &c[1])
                }
                _ => format!("{}={}", &c[1], c[2].trim()),
            })
            .collect::<Vec<_>>()
            .join("; ");
    }
    if !KEPT.contains(&key.as_str()) {
        return "[removed]".into();
    }
    if key == "list-id" {
        return names.text(
            pattern!(r"<[^>]*>")
                .find(&value)
                .map(|m| m.as_str())
                .unwrap_or("[removed]"),
        );
    }
    if key == "content-disposition" || key == "content-type" {
        // File names can identify people. Keep the extension, which matters for diagnosis.
        let value = pattern!(r#"(?i)\b(file)?name(\*\d*\*?)?\s*=\s*("[^"]*"|[^;]*)"#).replace_all(
            &value,
            |c: &Captures| {
                let file = c[3].trim_matches(['"', ' ']);
                let kind = file
                    .rsplit_once('.')
                    .map(|(_, e)| e)
                    .filter(|e| e.len() < 6 && e.bytes().all(|b| b.is_ascii_alphanumeric()))
                    .unwrap_or("bin");
                format!(
                    "{}name=\"file.{kind}\"",
                    c.get(1).map(|m| m.as_str()).unwrap_or("")
                )
            },
        );
        return value.into_owned();
    }
    let value =
        pattern!(r"(?i)\((?:authenticated sender|authenticated as|envelope-from|account)[^)]*\)")
            .replace_all(&value, "(removed)");
    let value = pattern!(r"\(([A-Za-z0-9_-]+)(\s+\[)").replace_all(&value, "(internal${2}");
    // Message IDs and "for" clauses hold an address, which text() covers.
    let value = names.text(&value);
    // A server without dots in its name still reveals something about the network.
    pattern!(r"(?i)\b(from|by|helo=|helo)(\s*)([A-Za-z0-9_-]+)(\s|\)|$)")
        .replace_all(&value, "${1}${2}internal${4}")
        .into_owned()
}
fn part(raw: &[u8], names: &mut Names, out: &mut String, depth: usize) {
    let headers = raw_headers(raw);
    for (name, value) in &headers {
        out.push_str(&format!("{name}: {}\r\n", header(name, value, names)));
    }
    out.push_str("\r\n");
    let kind = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| mailparse::parse_content_type(&unfold(v)));
    let body = split_message(raw).1;
    if let Some(boundary) = kind
        .as_ref()
        .filter(|k| k.mimetype.starts_with("multipart/"))
        .and_then(|k| k.params.get("boundary"))
        .filter(|_| depth < 20)
    {
        let text = String::from_utf8_lossy(body);
        let marker = format!("--{boundary}");
        let mut current: Option<String> = None;
        for line in text.split_inclusive('\n') {
            let bare = line.trim_end();
            if bare == marker || bare == format!("{marker}--") {
                if let Some(section) = current.take() {
                    part(section.as_bytes(), names, out, depth + 1);
                }
                out.push_str(bare);
                out.push_str("\r\n");
                if bare == marker {
                    current = Some(String::new())
                } else {
                    return;
                }
            } else if let Some(section) = &mut current {
                section.push_str(line);
            }
        }
        if let Some(section) = current {
            part(section.as_bytes(), names, out, depth + 1);
        }
    } else {
        out.push_str(&format!("[{} bytes removed]\r\n", body.len()));
    }
}
pub fn scrub(raw: &[u8]) -> (String, Finding) {
    let mut names = Names::default();
    let mut out = String::new();
    part(raw, &mut names, &mut out, 0);
    let finding = Finding::titled("message.scrub", "Share-Safe Copy", "message", Status::Info, "Names, addresses, hosts, public IPs, subject and content replaced")
        .fact("People replaced", names.people.len())
        .fact("Domains replaced", names.domains.len())
        .fact("Public IPs replaced", names.ips.len())
        .fact("Kept", "server route and times, message structure, and authentication results")
        .advice("Read the copy before you share it. Dates, server IDs and unusual text can still identify a message.")
        .advice("DKIM can’t be checked on this copy.")
        .with("output", out.clone().into());
    (out, finding)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn removes_personal_details_everywhere() {
        let raw = "Received: from mail.acme.com (mail.acme.com [198.51.100.7]) (Authenticated sender: jane) (janebox [10.1.1.1]) by mx.acme.com with ESMTPS id 9 for <bob@client.org>; Tue, 1 Dec 2026 10:00:00 +0000\r\nFrom: Jane Doe <jane@acme.com>\r\nTo: \"Bob, S\" <bob@client.org>, c@acme.com\r\nSubject: Secret plan\r\nX-Account: 12345-jane\r\nMessage-ID: <abc.jane@mail.acme.com>\r\nDKIM-Signature: v=1; d=acme.com; s=jane; b=AAA; h=from\r\nReturn-Path: <bounce+bob=client.org@acme.com>\r\nAuthentication-Results: mx.acme.com; dkim=pass header.d=acme.com; spf=pass smtp.mailfrom=jane@acme.com\r\nContent-Type: multipart/mixed; boundary=\"zz\"\r\n\r\npreamble jane\r\n--zz\r\nContent-Type: text/plain\r\n\r\nHi from Jane\r\n--zz\r\nContent-Type: application/pdf; name=\"jane.pdf\"\r\n\r\nAAAA\r\n--zz--\r\nepilogue jane\r\n";
        let (text, _) = scrub(raw.as_bytes());
        let lower = text.to_lowercase();
        for secret in [
            "jane", "bob", "acme", "client", "secret", "12345", "198.51", "aaa", "epilogue",
        ] {
            assert!(!lower.contains(secret), "{secret} leaked:\n{text}");
        }
        assert!(
            text.contains("d=domain1.example")
                && text.contains("dkim=pass header.d=domain1.example"),
            "{text}"
        );
        assert!(
            text.contains("with ESMTPS") && text.contains("10:00:00") && text.contains("file.pdf"),
            "{text}"
        );
        assert!(
            mailparse::parse_mail(text.as_bytes())
                .unwrap()
                .subparts
                .len()
                == 2
        );
    }
}
