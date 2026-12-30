//! Explains one message: its route, why its signatures fail, and what bulk senders must include.
use crate::{pattern, text::*, Finding, Status};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use mail_auth::{AuthenticatedMessage, DkimResult, MessageAuthenticator};
use mailparse::{MailHeaderMap, ParsedMail};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

/// Everything known about a message. `online` allows DNS lookups for public keys.
pub async fn analyze(raw: &[u8], online: bool, deadline: Duration) -> Vec<Finding> {
    let mut findings = vec![crate::message::inspect(raw).with("title", "Message".into())];
    let Ok(mail) = mailparse::parse_mail(raw) else {
        return findings;
    };
    if let Some(finding) = crate::bounce::explain_message(raw, &mail) {
        findings.push(finding);
    }
    findings.push(delivery_path(&mail));
    if mail
        .headers
        .get_first_value(crate::formats::CONVERTED)
        .is_some()
    {
        findings.push(Finding::titled(
            "dkim.explain",
            "DKIM Signature",
            "message",
            Status::Skip,
            "Not checked; converting from another format changes the bytes that DKIM signs",
        ));
    } else {
        findings.extend(signatures(raw, online, deadline).await);
        findings.extend(arc(raw, online, deadline).await);
    }
    findings.push(crate::safety::check(&mail));
    findings.push(bulk(raw, &mail));
    findings.extend(protection(&mail));
    findings
}

// MARK: Delivery path

struct Hop {
    from: String,
    by: String,
    protocol: String,
    ip: Option<IpAddr>,
    time: Option<i64>,
    encrypted: bool,
}
fn hop(value: &str) -> Hop {
    let value = unfold(value);
    let (route, date) = value.rsplit_once(';').unwrap_or((&value, ""));
    let word = |pattern: &regex::Regex| {
        pattern
            .captures(route)
            .map(|c| c[1].trim_end_matches([';', ',']).to_string())
            .unwrap_or_default()
    };
    let protocol = word(pattern!(r"(?i)\bwith\s+(?:Microsoft\s+)?([A-Za-z0-9]+)"));
    let upper = protocol.to_ascii_uppercase();
    // RFC 3848 names end in S for TLS (ESMTPS, ESMTPSA, LMTPS); others say so in a comment.
    let encrypted = matches!(
        upper.as_str(),
        "ESMTPS" | "ESMTPSA" | "LMTPS" | "LMTPSA" | "UTF8SMTPS" | "UTF8SMTPSA" | "HTTPS"
    ) || pattern!(r"(?i)\b(version=)?TLS\s?v?1").is_match(route);
    Hop {
        from: word(pattern!(r"(?i)^\s*from\s+(\S+)")),
        by: word(pattern!(r"(?i)\bby\s+(\S+)")),
        ip: pattern!(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
            .captures(route)
            .and_then(|c| c[1].parse().ok()),
        time: mailparse::dateparse(date.trim())
            .ok()
            .filter(|_| !date.trim().is_empty()),
        protocol,
        encrypted,
    }
}
pub fn delivery_path(mail: &ParsedMail<'_>) -> Finding {
    // Each server adds its line on top, so the last one is the first hop.
    let hops: Vec<Hop> = mail
        .headers
        .get_all_values("Received")
        .iter()
        .rev()
        .map(|v| hop(v))
        .collect();
    let finding = |status, summary: String| {
        Finding::titled("message.path", "Delivery Path", "message", status, summary)
    };
    if hops.is_empty() {
        return finding(
            Status::Info,
            "No Received headers, so this copy hasn’t been through a mail server".into(),
        );
    }
    let mut rows = vec![];
    let (mut plain, mut slow, mut skewed) = (0, 0, 0);
    let mut previous: Option<i64> = None;
    for (index, h) in hops.iter().enumerate() {
        let mut notes = vec![];
        let delay = h.time.zip(previous).map(|(now, before)| now - before);
        if let Some(delay) = delay {
            if delay < -5 {
                skewed += 1;
                notes.push(format!(
                    "clock runs {} behind the previous server",
                    duration(-delay)
                ));
            } else {
                if delay >= 300 {
                    slow += 1;
                }
                notes.push(format!("+{}", duration(delay.max(0))));
            }
        }
        previous = h.time.or(previous);
        let public = h.ip.is_some_and(|ip| !is_private(ip));
        let smtp = pattern!(r"(?i)SMTP").is_match(&h.protocol);
        if h.encrypted {
            notes.push("encrypted".into());
        } else if public && smtp {
            plain += 1;
            notes.push("NOT ENCRYPTED".into());
        }
        if let Some(ip) = h.ip {
            notes.push(ip.to_string());
        }
        if !h.protocol.is_empty() {
            notes.push(h.protocol.clone());
        }
        let route = match (h.from.is_empty(), h.by.is_empty()) {
            (false, false) => format!("{} → {}", h.from, h.by),
            (false, true) => h.from.clone(),
            (true, false) => format!("accepted by {}", h.by),
            _ => "unreadable Received line".into(),
        };
        rows.push((index + 1, route, notes.join(" · ")));
    }
    let times: Vec<i64> = hops.iter().filter_map(|h| h.time).collect();
    let total = times
        .last()
        .zip(times.first())
        .map(|(a, b)| a - b)
        .unwrap_or(0);
    let mut problems = vec![];
    if plain > 0 {
        problems.push(count(
            plain,
            "public hop without encryption",
            "public hops without encryption",
        ));
    }
    if slow > 0 {
        problems.push(count(
            slow,
            "hop took 5 minutes or more",
            "hops took 5 minutes or more",
        ));
    }
    if skewed > 0 {
        problems.push(count(
            skewed,
            "server clock out of step",
            "server clocks out of step",
        ));
    }
    let hop_count = count(hops.len(), "hop", "hops");
    let mut out = if problems.is_empty() {
        finding(
            Status::Pass,
            format!("{hop_count} in {}", duration(total.max(0))),
        )
    } else {
        finding(
            Status::Warn,
            format!("{hop_count}: {}", problems.join(", ")),
        )
    };
    for (tag, route, notes) in rows {
        out = out.row(tag, route, notes);
    }
    out.advice("Only the lines added by servers you trust are reliable. A sender can forge the earliest ones.")
}

// MARK: DKIM

fn relaxed_line(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len());
    for b in line {
        let space = matches!(b, b' ' | b'\t');
        if !space {
            out.push(*b);
        } else if out.last() != Some(&b' ') {
            out.push(b' ');
        }
    }
    if out.last() == Some(&b' ') {
        out.pop();
    }
    out
}
/// Body lines after canonicalization, without line endings or trailing blank lines.
fn body_lines(body: &[u8], relaxed: bool) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = body
        .split(|b| *b == b'\n')
        .map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if relaxed {
                relaxed_line(line)
            } else {
                line.to_vec()
            }
        })
        .collect();
    while lines.last().is_some_and(Vec::is_empty) {
        lines.pop();
    }
    lines
}
fn hash_lines<'a>(lines: impl IntoIterator<Item = &'a Vec<u8>>, relaxed: bool) -> Vec<u8> {
    let mut hasher = Sha256::new();
    let mut any = false;
    for line in lines {
        hasher.update(line);
        hasher.update(b"\r\n");
        any = true;
    }
    if !any && !relaxed {
        hasher.update(b"\r\n");
    }
    hasher.finalize().to_vec()
}
/// The body hash DKIM would compute, honoring an l= limit.
pub fn body_hash(body: &[u8], relaxed: bool, limit: Option<usize>) -> Vec<u8> {
    let lines = body_lines(body, relaxed);
    let Some(limit) = limit else {
        return hash_lines(&lines, relaxed);
    };
    let mut bytes: Vec<u8> = lines
        .iter()
        .flat_map(|l| [l.as_slice(), b"\r\n"].concat())
        .collect();
    if bytes.is_empty() && !relaxed {
        bytes = b"\r\n".to_vec();
    }
    Sha256::digest(&bytes[..limit.min(bytes.len())]).to_vec()
}
/// Finds lines whose removal restores the signed body: a footer, a banner, or an inserted block.
fn added_lines(body: &[u8], relaxed: bool, expected: &[u8]) -> Option<(usize, usize, Vec<String>)> {
    let lines = body_lines(body, relaxed);
    let show = |from: usize, to: usize| {
        let text = lines[from..to]
            .iter()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        Some((from, to, text))
    };
    let mut prefixes = vec![Sha256::new()];
    for line in &lines {
        let mut next = prefixes[prefixes.len() - 1].clone();
        next.update(line);
        next.update(b"\r\n");
        prefixes.push(next);
    }
    for end in (0..lines.len()).rev() {
        if end > 0
            && !lines[end - 1].is_empty()
            && prefixes[end].clone().finalize()[..] == *expected
        {
            return show(end, lines.len());
        }
    }
    // Trying every block is cubic, so only do it while it stays quick.
    let size: usize = lines.iter().map(|l| l.len() + 2).sum();
    if lines.len() * lines.len() / 2 * size / 3 > 150_000_000 {
        return None;
    }
    for (start, prefix) in prefixes.iter().enumerate().take(lines.len()) {
        for end in start + 1..lines.len() {
            let mut hasher = prefix.clone();
            for line in &lines[end..] {
                hasher.update(line);
                hasher.update(b"\r\n");
            }
            if hasher.finalize()[..] == *expected {
                return show(start, end);
            }
        }
    }
    None
}
fn signature_tags(value: &str) -> BTreeMap<String, String> {
    value
        .split(';')
        .filter_map(|t| t.split_once('='))
        .map(|(k, v)| {
            let v = if matches!(k.trim(), "b" | "bh" | "h") {
                v.split_whitespace().collect()
            } else {
                unfold(v)
            };
            (k.trim().to_string(), v)
        })
        .collect()
}
fn date(seconds: &str) -> String {
    seconds
        .parse()
        .ok()
        .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}
/// The message with a likely gateway tag such as "[EXTERNAL]" removed from the subject.
fn untagged_subject(raw: &[u8]) -> Option<(String, Vec<u8>)> {
    let text = std::str::from_utf8(split_message(raw).0).ok()?;
    let line = pattern!(r"(?im)^(Subject:[ \t]*)((?:\[[^\]\r\n]{1,60}\]|\([^)\r\n]{1,60}\)|\*{2,}[^*\r\n]{1,60}\*{2,}|(?:external|ext|caution|spam)\s*:)[ \t]*)")
        .captures(text)?;
    let (whole, tag) = (line.get(2)?, line[2].trim().to_string());
    let mut changed = raw[..whole.start()].to_vec();
    changed.extend_from_slice(&raw[whole.end()..]);
    Some((tag, changed))
}
async fn verify(raw: &[u8], deadline: Duration) -> Result<Vec<DkimResult>> {
    let message =
        AuthenticatedMessage::parse(raw).ok_or_else(|| anyhow::anyhow!("Unreadable message"))?;
    let auth = MessageAuthenticator::new_system_conf()?;
    let results = tokio::time::timeout(deadline, auth.verify_dkim(&message)).await?;
    Ok(results.iter().map(|r| r.result().clone()).collect())
}
pub async fn signatures(raw: &[u8], online: bool, deadline: Duration) -> Vec<Finding> {
    let headers = raw_headers(raw);
    let found: Vec<_> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("DKIM-Signature"))
        .map(|(_, v)| signature_tags(v))
        .collect();
    let title = "DKIM Signature";
    if found.is_empty() {
        return vec![Finding::titled(
            "dkim.explain",
            title,
            "message",
            Status::Warn,
            "This message has no DKIM signature",
        )
        .advice(
            "Turn on DKIM signing where this mail is sent. Large mailbox providers expect it.",
        )];
    }
    let results = if online {
        Some(verify(raw, deadline).await)
    } else {
        None
    };
    let from = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("From"))
        .and_then(|(_, v)| mailparse::addrparse(&unfold(v)).ok()?.extract_single_info())
        .map(|i| domain_of(&i.addr).to_string())
        .unwrap_or_default();
    let body = split_message(raw).1;
    let mut out = vec![];
    for (index, tags) in found.iter().enumerate() {
        let get = |k: &str| tags.get(k).map(String::as_str).unwrap_or("");
        let canon = get("c");
        let (header_canon, body_canon) = canon.split_once('/').unwrap_or((canon, "simple"));
        let relaxed = body_canon.eq_ignore_ascii_case("relaxed");
        let limit: Option<usize> = get("l").parse().ok();
        let sha256 = get("a").ends_with("sha256");
        let expected = STANDARD.decode(get("bh")).unwrap_or_default();
        let actual = body_hash(body, relaxed, limit);
        let body_ok = sha256.then_some(expected == actual);
        let mut advice = vec![];
        let mut inserted = String::new();
        let result = results
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .and_then(|r| r.get(index));
        let (status, summary) = if result == Some(&DkimResult::Pass) {
            (
                Status::Pass,
                "Valid: the signed parts haven’t changed since signing".to_string(),
            )
        } else if body_ok == Some(false) {
            advice.push(
                "Compare the message as sent with the message as received to see what changed it.",
            );
            match added_lines(body, relaxed, &expected).filter(|_| limit.is_none()) {
                Some((start, end, lines)) => {
                    inserted = lines.join("\n");
                    let last = end == body_lines(body, relaxed).len();
                    let n = count(end - start, "line", "lines");
                    let place = if last { "at the end".into() } else { format!("at body line {}", start + 1) };
                    advice.push("A mailing list or gateway probably adds this text. Sign after it, or exempt signed mail from it.");
                    (Status::Fail, format!("Broken: {n} added {place} after signing"))
                }
                None => (Status::Fail, "Broken: the body changed after signing. Rewritten links, re-encoding and edited HTML all cause this".into()),
            }
        } else if let Some(result) = result {
            let error = match result {
                DkimResult::Neutral(e)
                | DkimResult::Fail(e)
                | DkimResult::PermError(e)
                | DkimResult::TempError(e) => e.to_string(),
                _ => "not checked".into(),
            };
            let tagged = match untagged_subject(raw) {
                Some((tag, changed)) => matches!(verify(&changed, deadline).await, Ok(r) if r.get(index) == Some(&DkimResult::Pass)).then_some(tag),
                None => None,
            };
            if let Some(tag) = tagged {
                advice.push("Add the subject tag before signing, or stop tagging signed mail.");
                (
                    Status::Fail,
                    format!("Broken: “{tag}” was added to the subject after signing"),
                )
            } else if matches!(result, DkimResult::TempError(_)) {
                (Status::Error, format!("Couldn’t check: {error}"))
            } else {
                if body_ok == Some(true) {
                    advice.push("The body is intact. Either a signed header changed, or the published key isn’t the one that signed this message.");
                }
                (Status::Fail, format!("Not valid: {error}"))
            }
        } else if let Some(Err(e)) = &results {
            (Status::Error, format!("Couldn’t check the signature: {e}"))
        } else if body_ok == Some(true) {
            (
                Status::Info,
                "The body is unchanged since signing. The signature itself needs a DNS lookup"
                    .into(),
            )
        } else {
            (
                Status::Info,
                format!("Uses {}, whose body hash isn’t checked offline", get("a")),
            )
        };
        if limit.is_some() {
            advice.push("This signature covers only part of the body (l=), so anyone can append text without breaking it. Remove l=.");
        }
        if get("a").ends_with("sha1") {
            advice.push("SHA-1 signatures are no longer accepted. Switch to rsa-sha256.");
        }
        if header_canon.eq_ignore_ascii_case("simple") || header_canon.is_empty() {
            advice.push("“simple” header handling breaks if a server only re-wraps a header. relaxed/relaxed is safer.");
        }
        let signed: Vec<String> = get("h").split(':').map(str::to_ascii_lowercase).collect();
        let unsigned: Vec<&str> = [
            "From",
            "To",
            "Subject",
            "Date",
            "Message-ID",
            "Reply-To",
            "MIME-Version",
            "Content-Type",
        ]
        .into_iter()
        .filter(|n| {
            headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(n))
                && !signed.contains(&n.to_ascii_lowercase())
        })
        .collect();
        let mut finding = Finding::titled(
            "dkim.explain",
            title,
            &format!("{} ({})", get("d"), get("s")),
            status,
            summary,
        )
        .fact("Signed by", get("d"))
        .fact("Selector", get("s"))
        .fact(
            "Matches From domain",
            if same_org(get("d"), &from) {
                "yes"
            } else {
                "no, so it doesn’t count for DMARC"
            },
        )
        .fact("Algorithm", get("a"))
        .fact(
            "Canonicalization",
            if canon.is_empty() {
                "simple/simple"
            } else {
                canon
            },
        )
        .fact("Signed on", date(get("t")))
        .fact("Expires", date(get("x")))
        .fact("Signed headers", get("h").replace(':', ", "))
        .fact("Not signed", unsigned.join(", "))
        .fact(
            "Body hash",
            match body_ok {
                Some(true) => "matches",
                Some(false) => "doesn’t match",
                None => "",
            },
        )
        .fact("Signed body hash", get("bh"))
        .fact(
            "Actual body hash",
            if sha256 {
                STANDARD.encode(&actual)
            } else {
                String::new()
            },
        )
        .fact("Added text", inserted);
        for text in advice {
            finding = finding.advice(text);
        }
        out.push(finding);
    }
    out
}
pub async fn arc(raw: &[u8], online: bool, deadline: Duration) -> Option<Finding> {
    let headers = raw_headers(raw);
    let mut seals: Vec<_> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("ARC-Seal"))
        .map(|(_, v)| signature_tags(v))
        .collect();
    if seals.is_empty() {
        return None;
    }
    seals.sort_by_key(|s| s.get("i").and_then(|i| i.parse::<u32>().ok()));
    let links = count(seals.len(), "link", "links");
    let (status, summary) = if online {
        let result = async {
            let message = AuthenticatedMessage::parse(raw)
                .ok_or_else(|| anyhow::anyhow!("Unreadable message"))?;
            let auth = MessageAuthenticator::new_system_conf()?;
            let output = tokio::time::timeout(deadline, auth.verify_arc(&message)).await?;
            // The library exposes this result only through Debug.
            anyhow::Ok(format!("{output:?}"))
        }
        .await;
        match result {
            Ok(r) if r.contains("result: Pass") => {
                (Status::Pass, format!("Chain of {links} is intact"))
            }
            Ok(r) if r.contains("result: TempError") => {
                (Status::Error, "Couldn’t look up an ARC key".into())
            }
            Ok(_) => (Status::Warn, format!("Chain of {links} doesn’t verify")),
            Err(e) => (Status::Error, format!("Couldn’t check ARC: {e}")),
        }
    } else {
        (
            Status::Info,
            format!("Chain of {links}; checking it needs a DNS lookup"),
        )
    };
    let mut finding = Finding::titled("arc", "ARC Chain", "message", status, summary)
        .advice("ARC records what each forwarder saw. It only helps if you trust the forwarders that sealed it.");
    for seal in &seals {
        let get = |k: &str| seal.get(k).map(String::as_str).unwrap_or("");
        finding = finding.row(
            get("i"),
            get("d"),
            format!("chain was {} · {}", get("cv"), date(get("t"))),
        );
    }
    Some(finding)
}

// MARK: Bulk sender rules

pub fn bulk(raw: &[u8], mail: &ParsedMail<'_>) -> Finding {
    let headers = raw_headers(raw);
    let all = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    };
    let mut rows: Vec<(bool, &str, String)> = vec![];
    let from = addresses(mail, "From");
    let domain = from
        .first()
        .map(|(_, a)| domain_of(a).to_string())
        .unwrap_or_default();
    rows.push((
        all("From").len() == 1 && from.len() == 1,
        "One From address",
        from.iter()
            .map(|(_, a)| a.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    ));
    let signatures: Vec<_> = all("DKIM-Signature")
        .into_iter()
        .map(signature_tags)
        .collect();
    let aligned = signatures
        .iter()
        .any(|s| s.get("d").is_some_and(|d| same_org(d, &domain)));
    rows.push((
        aligned,
        "DKIM signature that matches From",
        if signatures.is_empty() {
            "no signature".into()
        } else {
            format!(
                "signed by {}",
                signatures
                    .iter()
                    .filter_map(|s| s.get("d").cloned())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
    ));
    let unsubscribe = all("List-Unsubscribe")
        .first()
        .map(|v| unfold(v))
        .unwrap_or_default();
    let one_click = all("List-Unsubscribe-Post")
        .first()
        .is_some_and(|v| unfold(v).eq_ignore_ascii_case("List-Unsubscribe=One-Click"));
    rows.push((
        one_click && pattern!(r"(?i)<https://").is_match(&unsubscribe),
        "One-click unsubscribe",
        match (unsubscribe.is_empty(), one_click) {
            (true, _) => "no List-Unsubscribe header".into(),
            (false, false) => "List-Unsubscribe-Post: List-Unsubscribe=One-Click is missing".into(),
            _ => unsubscribe.clone(),
        },
    ));
    if one_click && !signatures.is_empty() {
        let covered = signatures.iter().any(|s| {
            let h = s
                .get("h")
                .map(|h| h.to_ascii_lowercase())
                .unwrap_or_default();
            let names: Vec<&str> = h.split(':').collect();
            names.contains(&"list-unsubscribe") && names.contains(&"list-unsubscribe-post")
        });
        rows.push((
            covered,
            "Unsubscribe headers are signed",
            "DKIM must cover both headers".into(),
        ));
    }
    let ids = all("Message-ID");
    rows.push((
        ids.len() == 1 && pattern!(r"^\s*<[^<>@\s]+@[^<>@\s]+>\s*$").is_match(&unfold(ids[0])),
        "Valid Message-ID",
        ids.first()
            .map(|v| unfold(v))
            .unwrap_or_else(|| "missing".into()),
    ));
    let dates = all("Date");
    rows.push((
        dates.len() == 1 && mailparse::dateparse(&unfold(dates[0])).is_ok(),
        "Valid Date",
        dates
            .first()
            .map(|v| unfold(v))
            .unwrap_or_else(|| "missing".into()),
    ));
    let repeated: Vec<&str> = [
        "Subject",
        "To",
        "Cc",
        "Reply-To",
        "Sender",
        "MIME-Version",
        "Content-Type",
    ]
    .into_iter()
    .filter(|n| all(n).len() > 1)
    .collect();
    rows.push((
        repeated.is_empty(),
        "No repeated headers",
        if repeated.is_empty() {
            "each appears once".into()
        } else {
            repeated.join(", ")
        },
    ));
    let parts = parts(mail);
    let html: usize = parts
        .iter()
        .filter(|p| p.ctype.mimetype == "text/html")
        .filter_map(|p| p.get_body().ok())
        .map(|b| b.len())
        .sum();
    if html > 0 {
        let plain = parts
            .iter()
            .any(|p| p.ctype.mimetype == "text/plain" && file_name(p).is_none());
        rows.push((
            plain,
            "Plain-text version",
            if plain {
                "included".into()
            } else {
                "HTML only".into()
            },
        ));
        rows.push((
            html <= 102_000,
            "Fits Gmail’s display limit",
            format!("{} KB of HTML; Gmail cuts off around 102 KB", html / 1000),
        ));
    }
    let longest = raw
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l).len())
        .max()
        .unwrap_or(0);
    rows.push((
        longest <= 998,
        "Line length",
        format!("longest line is {longest} of 998 allowed"),
    ));
    let missing = rows.iter().filter(|r| !r.0).count();
    let mut out = Finding::titled(
        "message.bulk",
        "Bulk Sender Rules",
        &domain,
        if missing == 0 {
            Status::Pass
        } else {
            Status::Warn
        },
        if missing == 0 {
            "Meets the message rules for newsletters and other bulk mail".into()
        } else {
            format!(
                "{} for bulk mail",
                count(missing, "thing to fix", "things to fix")
            )
        },
    );
    rows.sort_by_key(|r| r.0);
    for (ok, name, detail) in rows {
        out = out.row(if ok { "ok" } else { "fix" }, name, detail);
    }
    out.advice("Unsubscribe rules apply to marketing mail, not to receipts or personal mail.")
        .advice(
            "Bulk senders also need SPF, DMARC and reverse DNS. Check those with a domain check.",
        )
}

/// S/MIME and OpenPGP, which are identified but not verified.
fn protection(mail: &ParsedMail<'_>) -> Option<Finding> {
    let mut kinds = vec![];
    for part in parts(mail) {
        let kind = part.ctype.mimetype.to_ascii_lowercase();
        let protocol = part
            .ctype
            .params
            .get("protocol")
            .map(|p| p.to_ascii_lowercase())
            .unwrap_or_default();
        let name = match kind.as_str() {
            "multipart/signed" if protocol.contains("pgp") => "Signed with OpenPGP",
            "multipart/signed" => "Signed with S/MIME",
            "multipart/encrypted" => "Encrypted with OpenPGP",
            "application/pkcs7-mime" | "application/x-pkcs7-mime" => {
                if part
                    .ctype
                    .params
                    .get("smime-type")
                    .is_some_and(|t| t.starts_with("signed"))
                {
                    "Signed with S/MIME (opaque)"
                } else {
                    "Encrypted with S/MIME"
                }
            }
            "text/plain" => match part.get_body() {
                Ok(b) if b.contains("-----BEGIN PGP MESSAGE-----") => {
                    "Encrypted with OpenPGP (inline)"
                }
                Ok(b) if b.contains("-----BEGIN PGP SIGNED MESSAGE-----") => {
                    "Signed with OpenPGP (inline)"
                }
                _ => continue,
            },
            _ => continue,
        };
        kinds.push(name);
    }
    (!kinds.is_empty()).then(|| {
        Finding::titled(
            "message.protection",
            "Signing and Encryption",
            "message",
            Status::Info,
            kinds.join(", "),
        )
        .advice(
            "Mailbench identifies this protection but doesn’t check its signature or certificate.",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashes_match_the_rfc() {
        // Empty-body hashes from RFC 6376 section 3.4.
        assert_eq!(
            STANDARD.encode(body_hash(b"", false, None)),
            "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="
        );
        assert_eq!(
            STANDARD.encode(body_hash(b"", true, None)),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        assert_eq!(
            body_hash(b" C \r\nD \t E\r\n\r\n\r\n", true, None),
            body_hash(b" C\nD E\n", true, None)
        );
        assert_eq!(
            body_hash(b"abc\r\nmore", true, Some(5)),
            body_hash(b"abc\r\n", true, None)
        );
    }
    #[test]
    fn finds_footers_banners_and_blocks() {
        let signed = body_hash(b"Hello\r\nthere\r\nfriend\r\n", true, None);
        let find = |b: &[u8]| added_lines(b, true, &signed).map(|(a, b, t)| (a, b, t.join("|")));
        assert_eq!(
            find(b"Hello\r\nthere\r\nfriend\r\n--\r\nList footer\r\n"),
            Some((3, 5, "--|List footer".into()))
        );
        assert_eq!(
            find(b"CAUTION\r\nHello\r\nthere\r\nfriend\r\n"),
            Some((0, 1, "CAUTION".into()))
        );
        assert_eq!(
            find(b"Hello\r\nAD\r\nthere\r\nfriend\r\n"),
            Some((1, 2, "AD".into()))
        );
        assert_eq!(find(b"Goodbye\r\n"), None);
    }
    #[test]
    fn reads_the_route() {
        let raw = b"Received: from b.example (b.example [203.0.113.9]) by c.example with ESMTP id 2; Tue, 1 Dec 2026 10:10:00 +0000\r\nReceived: from a.example ([10.0.0.1]) by b.example with ESMTPS id 1;\r\n Tue, 1 Dec 2026 10:00:00 +0000\r\nFrom: a@a.example\r\n\r\nhi";
        let f = delivery_path(&mailparse::parse_mail(raw).unwrap());
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.evidence["rows"][0]["value"], "a.example → b.example");
        let second = f.evidence["rows"][1]["detail"].as_str().unwrap();
        assert!(
            second.contains("+10 min") && second.contains("NOT ENCRYPTED"),
            "{second}"
        );
    }
    #[test]
    fn removes_only_the_subject_tag() {
        let (tag, changed) =
            untagged_subject(b"From: a@b.c\r\nSubject: [EXTERNAL] Hi\r\n\r\nx").unwrap();
        assert_eq!(tag, "[EXTERNAL]");
        assert_eq!(changed, b"From: a@b.c\r\nSubject: Hi\r\n\r\nx");
        assert!(untagged_subject(b"Subject: Hi\r\n\r\nx").is_none());
    }
    #[test]
    fn checks_bulk_rules() {
        let raw = b"From: News <n@example.com>\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@example.com>\r\nList-Unsubscribe: <https://example.com/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\nDKIM-Signature: v=1; a=rsa-sha256; d=mail.example.com; s=x; h=From:List-Unsubscribe:List-Unsubscribe-Post; bh=; b=\r\n\r\nhi\r\n";
        assert_eq!(
            bulk(raw, &mailparse::parse_mail(raw).unwrap()).status,
            Status::Pass
        );
        let raw = b"From: n@example.com\r\n\r\nhi\r\n";
        assert_eq!(
            bulk(raw, &mailparse::parse_mail(raw).unwrap()).status,
            Status::Warn
        );
    }
}
