//! Shows what changed between two copies of a message, such as before and after a gateway.
use crate::{safety, text::*, Finding, Status};
use anyhow::Result;
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};
use std::collections::BTreeSet;

fn text_of(mail: &mailparse::ParsedMail<'_>, kind: &str) -> String {
    parts(mail)
        .iter()
        .filter(|p| p.ctype.mimetype == kind && file_name(p).is_none())
        .filter_map(|p| p.get_body().ok())
        .collect::<Vec<_>>()
        .join("\n")
        .replace("\r\n", "\n")
}
fn body(name: &str, title: &str, before: &str, after: &str) -> Option<Finding> {
    if before.is_empty() && after.is_empty() {
        return None;
    }
    if before == after {
        return Some(Finding::titled(
            name,
            title,
            "body",
            Status::Pass,
            "Identical",
        ));
    }
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_secs(5))
        .diff_lines(before, after);
    let (mut added, mut removed, mut lines) = (0, 0, vec![]);
    for change in diff.iter_all_changes() {
        let mark = match change.tag() {
            ChangeTag::Insert => {
                added += 1;
                "+"
            }
            ChangeTag::Delete => {
                removed += 1;
                "-"
            }
            ChangeTag::Equal => continue,
        };
        if lines.len() < 400 {
            let text: String = change.value().trim_end().chars().take(300).collect();
            lines.push(format!("{mark} {text}"));
        }
    }
    Some(
        Finding::titled(
            name,
            title,
            "body",
            Status::Warn,
            format!("{added} added, {removed} removed (lines)"),
        )
        .with("output", lines.join("\n").into()),
    )
}
pub fn compare(before: &[u8], after: &[u8]) -> Result<Vec<Finding>> {
    let (a, b) = (
        mailparse::parse_mail(before)?,
        mailparse::parse_mail(after)?,
    );
    let (ha, hb) = (raw_headers(before), raw_headers(after));
    let values = |h: &[(String, String)], name: &str| -> Vec<String> {
        h.iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| unfold(v))
            .collect()
    };
    let mut rows = vec![];
    let mut seen = BTreeSet::new();
    for (name, _) in ha.iter().chain(&hb) {
        if !seen.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let (old, new) = (values(&ha, name), values(&hb, name));
        if old == new {
            continue;
        }
        let gone: Vec<_> = old.iter().filter(|v| !new.contains(v)).cloned().collect();
        let fresh: Vec<_> = new.iter().filter(|v| !old.contains(v)).cloned().collect();
        match (gone.is_empty(), fresh.is_empty()) {
            (true, false) => rows.push(("added", name, fresh.join("\n"))),
            (false, true) => rows.push(("removed", name, gone.join("\n"))),
            _ => rows.push((
                "changed",
                name,
                format!("was {}\nnow {}", gone.join("\n"), fresh.join("\n")),
            )),
        }
    }
    let tally = |t: &str| rows.iter().filter(|r| r.0 == t).count();
    let mut headers = Finding::titled(
        "compare.headers",
        "Headers",
        "headers",
        if rows.is_empty() {
            Status::Pass
        } else if tally("changed") + tally("removed") > 0 {
            Status::Warn
        } else {
            Status::Info
        },
        if rows.is_empty() {
            "Identical".into()
        } else {
            format!(
                "{} added, {} removed, {} changed",
                tally("added"),
                tally("removed"),
                tally("changed")
            )
        },
    );
    for (tag, name, detail) in &rows {
        headers = headers.row(tag, name, detail);
    }
    let mut out = vec![headers];
    let (ta, tb) = (text_of(&a, "text/plain"), text_of(&b, "text/plain"));
    let (wa, wb) = (text_of(&a, "text/html"), text_of(&b, "text/html"));
    out.extend(body("compare.text", "Plain Text", &ta, &tb));
    out.extend(body("compare.html", "HTML", &wa, &wb));
    let set = |html: &str| {
        safety::links(html)
            .into_iter()
            .map(|(l, _)| l)
            .collect::<Vec<_>>()
    };
    let (la, lb) = (set(&wa), set(&wb));
    if !la.is_empty() || !lb.is_empty() {
        // Links in the same position are the same link, so a rewrite shows as a pair.
        let pairs: Vec<_> = if la.len() == lb.len() {
            la.iter().zip(&lb).filter(|(x, y)| x != y).collect()
        } else {
            vec![]
        };
        let same = la == lb;
        let mut links = Finding::titled(
            "compare.links",
            "Links",
            "links",
            if same { Status::Pass } else { Status::Warn },
            if same {
                "Identical".to_string()
            } else if pairs.is_empty() {
                format!("{} before, {} after", la.len(), lb.len())
            } else {
                format!("{} rewritten", count(pairs.len(), "link was", "links were"))
            },
        );
        for (x, y) in pairs.into_iter().take(50) {
            links = links.row("link", x, format!("now {y}"));
        }
        out.push(links);
    }
    let files = |m: &mailparse::ParsedMail<'_>| -> Vec<(String, String, usize)> {
        parts(m)
            .iter()
            .filter_map(|p| Some((file_name(p)?, p.get_body_raw().ok()?)))
            .map(|(n, d)| (n, format!("{:x}", Sha256::digest(&d)), d.len()))
            .collect()
    };
    let (fa, fb) = (files(&a), files(&b));
    if !fa.is_empty() || !fb.is_empty() {
        let same = fa == fb;
        let mut f = Finding::titled(
            "compare.attachments",
            "Attachments",
            "attachments",
            if same { Status::Pass } else { Status::Warn },
            if same {
                format!("{} identical", fa.len())
            } else {
                "Attachments differ".into()
            },
        );
        for (name, hash, size) in &fa {
            let state = match fb.iter().find(|x| x.0 == *name) {
                None => "removed",
                Some(x) if x.1 == *hash => "same",
                _ => "changed",
            };
            f = f.row(state, name, format!("{size} bytes"));
        }
        for (name, _, size) in fb.iter().filter(|x| !fa.iter().any(|y| y.0 == x.0)) {
            f = f.row("added", name, format!("{size} bytes"));
        }
        out.push(f);
    }
    let same = crate::explain::body_hash(split_message(before).1, true, None)
        == crate::explain::body_hash(split_message(after).1, true, None);
    out.push(Finding::titled(
        "compare.signature",
        "Effect on DKIM",
        "body",
        if same { Status::Pass } else { Status::Warn },
        if same {
            "The raw body is unchanged, so existing DKIM body hashes still match"
        } else {
            "The raw body changed, so DKIM signatures made before the change will break"
        },
    ));
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_gateway_changes() {
        let a = b"Subject: Hi\r\nContent-Type: text/html\r\n\r\n<a href=\"https://a.example\">x</a>\r\n";
        let b = b"Received: x\r\nSubject: [EXT] Hi\r\nContent-Type: text/html\r\n\r\n<a href=\"https://safe.example/?u=a\">x</a>\r\n";
        let f = compare(a, b).unwrap();
        assert_eq!(f[0].summary, "1 added, 0 removed, 1 changed");
        assert!(f.iter().any(|f| f.summary == "1 link was rewritten"));
        assert_eq!(f.last().unwrap().status, Status::Warn);
        assert!(compare(a, a)
            .unwrap()
            .iter()
            .all(|f| f.status == Status::Pass));
    }
}
