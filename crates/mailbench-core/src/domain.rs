//! Domain policies beyond the basics: the SPF tree, DKIM selectors, MTA-STS, TLS-RPT, DANE, BIMI,
//! mail app setup, and a builder for new records. Nothing here changes DNS.
use crate::{
    auth,
    dns::{absolute, Dns, Negative},
    pattern,
    text::*,
    Finding, Status,
};
use anyhow::{bail, Result};
use futures_util::future::{join_all, BoxFuture, FutureExt};
use hickory_resolver::proto::rr::RecordType;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

// MARK: SPF tree

#[derive(Default)]
struct Walk {
    rows: Vec<(String, String, String)>,
    lookups: usize,
    empty: usize,
    problems: Vec<String>,
    ranges: Vec<(IpAddr, u8, String)>,
    path: Vec<String>,
}
fn range(value: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = value
        .split_once('/')
        .map(|(i, b)| (i, Some(b)))
        .unwrap_or((value, None));
    let ip: IpAddr = ip.parse().ok()?;
    let most = if ip.is_ipv4() { 32 } else { 128 };
    let bits = bits.map_or(Some(most), |b| b.parse().ok())?;
    (bits <= most).then_some((ip, bits))
}
fn contains(outer: (IpAddr, u8), inner: (IpAddr, u8)) -> bool {
    let bits = |ip| match ip {
        IpAddr::V4(v) => (u32::from(v) as u128) << 96,
        IpAddr::V6(v) => u128::from(v),
    };
    let same =
        |n: u8| n == 0 || bits(outer.0) >> (128 - n as u32) == bits(inner.0) >> (128 - n as u32);
    outer.0.is_ipv4() == inner.0.is_ipv4() && outer.1 <= inner.1 && same(outer.1)
}
fn walk<'a>(
    dns: &'a Dns,
    domain: String,
    depth: usize,
    redirected: bool,
    w: &'a mut Walk,
) -> BoxFuture<'a, ()> {
    async move {
        // Follow somewhat past the limit so the real total is visible, but never without end.
        if w.path.contains(&domain) {
            w.problems.push(format!("{domain} includes itself"));
            return;
        }
        if depth > 10 || w.lookups > 40 {
            w.problems
                .push("Stopped following includes; there are too many".into());
            return;
        }
        let indent = "    ".repeat(depth);
        let records = match dns.txt(&domain).await {
            Ok(r) => r,
            Err(e) if Negative::from_error(&e).is_some() => vec![],
            Err(e) => {
                w.problems.push(format!("Couldn’t look up {domain}: {e}"));
                return;
            }
        };
        let spf: Vec<_> = records
            .iter()
            .filter(|r| {
                r.split_whitespace()
                    .next()
                    .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
            })
            .collect();
        let [record] = spf[..] else {
            if depth > 0 {
                w.empty += usize::from(records.is_empty());
                w.problems.push(format!(
                    "{domain} has {}",
                    if spf.is_empty() {
                        "no SPF record"
                    } else {
                        "more than one SPF record"
                    }
                ));
            }
            return;
        };
        w.path.push(domain.clone());
        let has_all = pattern!(r"(?i)(^|\s)[+?~-]?all(\s|$)").is_match(record);
        for term in record.split_whitespace().skip(1) {
            let bare = term.trim_start_matches(['+', '-', '~', '?']);
            let lower = bare.to_lowercase();
            let (name, value) = lower
                .split_once([':', '='])
                .unwrap_or((lower.split('/').next().unwrap_or(""), ""));
            let shown = format!("{indent}{term}");
            match name {
                "include" | "redirect" => {
                    if name == "redirect" && has_all {
                        w.rows.push((
                            "".into(),
                            shown,
                            "ignored, because the record also has “all”".into(),
                        ));
                        continue;
                    }
                    w.lookups += 1;
                    let tag = format!("#{}", w.lookups);
                    if value.contains('%') {
                        w.rows.push((
                            tag,
                            shown,
                            "depends on each message, so it can’t be followed here".into(),
                        ));
                        continue;
                    }
                    w.rows.push((tag, shown, String::new()));
                    walk(
                        dns,
                        value.trim_end_matches('.').to_string(),
                        depth + 1,
                        name == "redirect" && (depth == 0 || redirected),
                        w,
                    )
                    .await;
                }
                "a" | "mx" | "exists" | "ptr" => {
                    w.lookups += 1;
                    let host = value
                        .split('/')
                        .next()
                        .filter(|h| !h.is_empty())
                        .unwrap_or(&domain)
                        .to_string();
                    let mut detail = String::new();
                    if name == "ptr" {
                        detail = "slow and discouraged; replace it with ip4 or include".into();
                        w.problems.push("“ptr” is discouraged".into());
                    } else if !host.contains('%') && name != "exists" {
                        let answer = if name == "a" {
                            dns.resolver
                                .lookup_ip(absolute(&host))
                                .await
                                .map(|a| a.iter().map(|i| i.to_string()).collect::<Vec<_>>())
                        } else {
                            dns.resolver
                                .mx_lookup(absolute(&host))
                                .await
                                .map(|a| a.iter().map(|m| m.exchange().to_utf8()).collect())
                        };
                        match answer {
                            Ok(found) => {
                                detail = found.join(", ");
                                if name == "mx" && found.len() > 10 {
                                    w.problems
                                        .push(format!("{host} has more than 10 MX records"));
                                }
                            }
                            Err(_) => {
                                w.empty += 1;
                                detail = "finds nothing".into();
                            }
                        }
                    }
                    w.rows.push((format!("#{}", w.lookups), shown, detail));
                }
                "ip4" | "ip6" => {
                    // A split at ':' keeps an IPv6 address whole.
                    let mut detail = String::new();
                    if let Some((ip, bits)) = range(value) {
                        if let Some((_, _, owner)) = w
                            .ranges
                            .iter()
                            .find(|(i, b, _)| contains((*i, *b), (ip, bits)))
                        {
                            detail = format!("already covered by {owner}");
                        }
                        w.ranges.push((ip, bits, term.to_string()));
                    } else {
                        w.problems.push(format!("{term} isn’t a valid address"));
                    }
                    w.rows.push((String::new(), shown, detail));
                }
                "all" => {
                    let detail = match term.chars().next() {
                        // An include uses only the matches inside it, so its own “all” has no effect.
                        _ if depth > 0 && !redirected => "",
                        Some('-') => "everything else fails",
                        Some('~') => "everything else is suspicious (soft fail)",
                        Some('?') => "no opinion on everything else",
                        _ => "ANYONE may send as this domain",
                    };
                    if detail.starts_with("ANYONE") {
                        w.problems
                            .push("“+all” lets anyone send as this domain".into());
                    }
                    w.rows.push((String::new(), shown, detail.into()));
                }
                _ => w.rows.push((String::new(), shown, String::new())),
            }
        }
        w.path.pop();
    }
    .boxed()
}
pub async fn spf_tree(dns: &Dns, domain: &str) -> Finding {
    let start = Instant::now();
    let mut w = Walk::default();
    walk(
        dns,
        domain.trim_end_matches('.').to_lowercase(),
        0,
        false,
        &mut w,
    )
    .await;
    let repeats = w
        .rows
        .iter()
        .filter(|r| r.2.starts_with("already covered"))
        .count();
    let over = w.lookups > 10;
    w.problems.dedup();
    let status = if over
        || w.empty > 2
        || w.problems
            .iter()
            .any(|p| p.contains("SPF record") || p.contains("+all") || p.contains("itself"))
    {
        Status::Fail
    } else if !w.problems.is_empty() || w.lookups > 8 || repeats > 0 {
        Status::Warn
    } else if w.rows.is_empty() {
        Status::Skip
    } else {
        Status::Pass
    };
    let summary = if w.rows.is_empty() && w.problems.is_empty() {
        "There’s no SPF record to follow".into()
    } else {
        format!("Uses {} of 10 allowed DNS lookups", w.lookups)
    };
    let mut out = Finding::titled("spf.tree", "SPF Tree", domain, status, summary)
        .timed(start)
        .fact("DNS lookups", format!("{} of 10", w.lookups))
        .fact("Empty lookups", format!("{} of 2", w.empty))
        .fact("Problems", w.problems.join("\n"))
        .with("lookups", w.lookups.into());
    for (tag, value, detail) in w.rows {
        out = out.row(tag, value, detail);
    }
    if over {
        out = out.advice("Receivers stop at 10 lookups and treat SPF as broken. Remove services you no longer use, or move some to a subdomain.");
    }
    if w.empty > 2 {
        out = out.advice(
            "More than 2 lookups found nothing, which also breaks SPF. Remove the dead entries.",
        );
    }
    if repeats > 0 {
        out = out.advice(&format!(
            "{} already covered by another entry and can go.",
            count(repeats, "address range is", "address ranges are")
        ));
    }
    out
}

// MARK: DKIM selectors

const SELECTORS: &[&str] = &[
    "default",
    "dkim",
    "mail",
    "email",
    "key",
    "key1",
    "key2",
    "k1",
    "k2",
    "k3",
    "s1",
    "s2",
    "s1024",
    "s2048",
    "selector",
    "selector1",
    "selector2",
    "google",
    "20161025",
    "20210112",
    "20230601",
    "20221208",
    "mandrill",
    "mxvault",
    "smtp",
    "smtpapi",
    "sendgrid",
    "mailjet",
    "mailgun",
    "mg",
    "pic",
    "krs",
    "zoho",
    "zmail",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "fm1",
    "fm2",
    "fm3",
    "mesmtp",
    "sig1",
    "cm",
    "ctct1",
    "ctct2",
    "hs1",
    "hs2",
    "pm",
    "sm",
    "scph0",
    "everlytickey1",
    "everlytickey2",
    "turbo-smtp",
    "sib",
    "brevo1",
    "brevo2",
    "resend",
    "amazonses",
    "zendesk1",
    "zendesk2",
    "dk",
    "dkim1",
    "dkim2",
    "m1",
    "m2",
    "mta",
    "mx",
    "postmark",
    "ml",
    "ms",
    "cf2024-1",
    "halon",
    "x",
    "a",
    "test",
    "main",
    "default1",
];
pub async fn dkim_discover(dns: &Dns, domain: &str) -> Vec<Finding> {
    let start = Instant::now();
    // A wildcard record would make every guess look right.
    let decoy = format!(
        "mailbench-{}._domainkey.{domain}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    if dns.txt(&decoy).await.is_ok() {
        return vec![Finding::titled(
            "dkim.discover",
            "DKIM Selectors",
            domain,
            Status::Warn,
            "Every name answers, so selectors can’t be guessed here",
        )
        .timed(start)];
    }
    let mut found = vec![];
    let mut errors = 0;
    for group in SELECTORS.chunks(20) {
        let answers = join_all(
            group
                .iter()
                .map(|s| async move { (*s, dns.txt(&format!("{s}._domainkey.{domain}")).await) }),
        )
        .await;
        for (selector, answer) in answers {
            match answer {
                Ok(records) if records.iter().any(|r| r.contains("p=")) => found.push(selector),
                Err(e) if Negative::from_error(&e).is_none() => errors += 1,
                _ => {}
            }
        }
    }
    let mut out = Finding::titled("dkim.discover", "DKIM Selectors", domain, if found.is_empty() { Status::Info } else { Status::Pass },
        if found.is_empty() { format!("None of {} common selectors is in use", SELECTORS.len()) } else { format!("Found {}: {}", count(found.len(), "selector", "selectors"), found.join(", ")) })
        .timed(start)
        .fact("Names tried", SELECTORS.len())
        .fact("Lookups that failed", if errors > 0 { errors.to_string() } else { String::new() })
        .advice("Selectors can have any name, so others may exist. The s= tag in a signed message shows the one in use.");
    if errors > 0 {
        out.status = Status::Warn;
    }
    let keys = join_all(found.iter().map(|s| auth::dkim_key(dns, domain, s))).await;
    let mut all = vec![out];
    all.extend(keys);
    all
}

// MARK: Web

/// Reads a small text file over HTTPS.
pub(crate) async fn fetch(url: &str, redirects: bool, timeout: Duration) -> Result<String> {
    let policy = if redirects {
        reqwest::redirect::Policy::limited(5)
    } else {
        reqwest::redirect::Policy::none()
    };
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(policy)
        .timeout(timeout)
        .user_agent("mailbench")
        .build()?;
    let mut response = client.get(url).send().await?;
    if !response.status().is_success() {
        bail!("{url} answered {}", response.status());
    }
    let mut body = vec![];
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > 1 << 20 {
            bail!("{url} is unexpectedly large");
        }
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

// MARK: Policies

/// The single record that starts with a version tag, or why there isn't one.
async fn versioned(dns: &Dns, name: &str, version: &str) -> Result<Option<String>> {
    let records = match dns.txt(name).await {
        Ok(r) => r,
        Err(e) if Negative::from_error(&e).is_some() => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut found: Vec<_> = records
        .into_iter()
        .filter(|r| r.split(';').next().is_some_and(|v| v.trim() == version))
        .collect();
    if found.len() > 1 {
        bail!("{name} has more than one {version} record, so receivers ignore them all");
    }
    Ok(found.pop())
}
async fn mx_hosts(dns: &Dns, domain: &str) -> Vec<String> {
    dns.resolver
        .mx_lookup(absolute(domain))
        .await
        .map(|a| {
            let mut list: Vec<_> = a
                .iter()
                .map(|m| {
                    (
                        m.preference(),
                        m.exchange().to_utf8().trim_end_matches('.').to_lowercase(),
                    )
                })
                .filter(|m| !m.1.is_empty())
                .collect();
            list.sort();
            list.into_iter().map(|m| m.1).collect()
        })
        .unwrap_or_default()
}
fn covers(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (pattern.to_lowercase(), host.to_lowercase());
    match pattern.strip_prefix("*.") {
        Some(rest) => host.split_once('.').is_some_and(|(_, h)| h == rest),
        None => pattern == host,
    }
}
fn policy_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
        .collect()
}
pub async fn mta_sts(dns: &Dns, domain: &str, timeout: Duration) -> Finding {
    let start = Instant::now();
    let make = |status, summary: String| {
        Finding::titled("mta-sts", "MTA-STS", domain, status, summary).timed(start)
    };
    let record = match versioned(dns, &format!("_mta-sts.{domain}"), "v=STSv1").await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return make(
                Status::Info,
                "Not set up. Senders may fall back to unencrypted delivery".into(),
            )
            .advice("MTA-STS is optional. It tells senders to insist on encryption.")
        }
        Err(e) => {
            return make(
                if e.to_string().contains("more than one") {
                    Status::Fail
                } else {
                    Status::Error
                },
                e.to_string(),
            )
        }
    };
    let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
    let (policy, hosts) = tokio::join!(fetch(&url, false, timeout), mx_hosts(dns, domain));
    let policy = match policy {
        Ok(p) => p,
        Err(e) => {
            return make(
                Status::Fail,
                "The DNS record exists, but the policy file can’t be read".into(),
            )
            .fact("Record", record)
            .fact("Policy", url)
            .fact("Error", format!("{e:#}"))
            .advice("Serve the file over HTTPS with a valid certificate and no redirect.")
        }
    };
    let lines = policy_lines(&policy);
    let get = |k: &str| {
        lines
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let patterns: Vec<_> = lines
        .iter()
        .filter(|(k, _)| k == "mx")
        .map(|(_, v)| v.clone())
        .collect();
    let missing: Vec<_> = hosts
        .iter()
        .filter(|h| !patterns.iter().any(|p| covers(p, h)))
        .cloned()
        .collect();
    let age: u64 = get("max_age").parse().unwrap_or(0);
    let mode = get("mode");
    let (status, summary) =
        if get("version") != "STSv1" || !matches!(mode, "enforce" | "testing" | "none") || age == 0
        {
            (Status::Fail, "The policy file is invalid".to_string())
        } else if mode != "none" && !missing.is_empty() {
            (
                Status::Fail,
                format!("The policy leaves out {}", missing.join(", ")),
            )
        } else if mode == "enforce" {
            (
                Status::Pass,
                "Senders must encrypt mail to this domain".into(),
            )
        } else if mode == "testing" {
            (
                Status::Warn,
                "In testing mode, so nothing is enforced yet".into(),
            )
        } else {
            (Status::Info, "Turned off (mode: none)".into())
        };
    let mut out = make(status, summary)
        .fact("Mode", mode)
        .fact("Mail servers allowed", patterns.join("\n"))
        .fact("Remembered for", duration(age as i64))
        .fact("Record", record)
        .fact("Policy", url)
        .with("output", policy.into());
    if !missing.is_empty() {
        out = out.advice(
            "Add every MX host to the policy, or senders that enforce it will refuse to deliver.",
        );
    }
    if mode == "testing" {
        out = out.advice("Switch to enforce once your TLS reports show no failures.");
    }
    if age > 0 && age < 86_400 {
        out = out.advice("max_age is under a day. A week or more gives real protection.");
    }
    out
}
pub async fn tls_rpt(dns: &Dns, domain: &str) -> Finding {
    let start = Instant::now();
    let make = |status, summary: &str| {
        Finding::titled("tls-rpt", "TLS Reporting", domain, status, summary).timed(start)
    };
    match versioned(dns, &format!("_smtp._tls.{domain}"), "v=TLSRPTv1").await {
        Ok(None) => make(
            Status::Info,
            "Not set up. You won’t hear about encryption failures",
        )
        .advice("Optional. Publish a TXT record at _smtp._tls to get daily reports."),
        Ok(Some(record)) => {
            let rua = auth::tags(&record)
                .ok()
                .and_then(|t| t.get("rua").cloned())
                .unwrap_or_default();
            let valid = !rua.is_empty()
                && rua
                    .split(',')
                    .all(|u| u.trim().starts_with("mailto:") || u.trim().starts_with("https://"));
            make(
                if valid { Status::Pass } else { Status::Fail },
                if valid {
                    "Reports are requested"
                } else {
                    "The record has no valid report address"
                },
            )
            .fact("Reports go to", rua.replace(',', "\n"))
            .fact("Record", record)
        }
        Err(e) => make(
            if e.to_string().contains("more than one") {
                Status::Fail
            } else {
                Status::Error
            },
            &e.to_string(),
        ),
    }
}
pub async fn dane(dns: &Dns, domain: &str) -> Finding {
    let start = Instant::now();
    let make = |status, summary: String| {
        Finding::titled("dane", "DANE", domain, status, summary).timed(start)
    };
    let hosts = mx_hosts(dns, domain).await;
    if hosts.is_empty() {
        return make(Status::Skip, "No mail servers to check".into());
    }
    let answers = join_all(hosts.iter().map(|h| {
        dns.resolver
            .lookup(absolute(&format!("_25._tcp.{h}")), RecordType::TLSA)
    }))
    .await;
    let mut rows = vec![];
    let (mut with, mut errors) = (0, 0);
    for (host, answer) in hosts.iter().zip(answers) {
        match answer {
            Ok(a) => {
                let records: Vec<_> = a.iter().map(ToString::to_string).collect();
                with += 1;
                rows.push(("found", host, records.join("\n")));
            }
            Err(e) if Negative::of(&e).is_some() => rows.push(("none", host, String::new())),
            Err(e) => {
                errors += 1;
                rows.push(("error", host, e.to_string()));
            }
        }
    }
    let mut out = if with == 0 && errors > 0 {
        make(Status::Error, "Couldn’t look up TLSA records".into())
    } else if with == 0 {
        make(Status::Info, "Not set up on any mail server".into())
            .advice("DANE is optional and needs DNSSEC. MTA-STS is the simpler choice.")
    } else if with < hosts.len() {
        make(
            Status::Warn,
            format!("{with} of {} mail servers have TLSA records", hosts.len()),
        )
    } else {
        make(Status::Info, "Every mail server has TLSA records".into())
    };
    for (tag, host, detail) in rows {
        out = out.row(tag, host, detail);
    }
    if with > 0 {
        out = out.advice("Mailbench doesn’t validate DNSSEC or compare these records with the servers’ certificates. Senders ignore DANE without DNSSEC.");
    }
    out
}
pub async fn bimi(dns: &Dns, domain: &str) -> Finding {
    let start = Instant::now();
    let make = |status, summary: &str| {
        Finding::titled("bimi", "BIMI Logo", domain, status, summary).timed(start)
    };
    let record = match versioned(dns, &format!("default._bimi.{domain}"), "v=BIMI1").await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return make(Status::Info, "Not set up")
                .advice("Optional. BIMI shows your logo in some inboxes.")
        }
        Err(e) => {
            return make(
                if e.to_string().contains("more than one") {
                    Status::Fail
                } else {
                    Status::Error
                },
                &e.to_string(),
            )
        }
    };
    let tags = auth::tags(&record).unwrap_or_default();
    let get = |k: &str| tags.get(k).cloned().unwrap_or_default();
    let (logo, mark) = (get("l"), get("a"));
    let policy = auth::dmarc_record(dns, domain).await;
    let p = policy.evidence["tags"]["p"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let enforced = matches!(p.as_str(), "quarantine" | "reject")
        && policy.evidence["tags"]["pct"]
            .as_str()
            .is_none_or(|v| v == "100");
    let (status, summary) = if logo.is_empty() && mark.is_empty() {
        (Status::Info, "The domain declines to show a logo")
    } else if !logo.starts_with("https://") {
        (Status::Fail, "The logo address must start with https://")
    } else if !enforced {
        (
            Status::Fail,
            "The logo won’t show, because DMARC isn’t fully enforced",
        )
    } else if mark.is_empty() {
        (
            Status::Warn,
            "Published without a certificate, which Gmail and Apple require",
        )
    } else {
        (Status::Pass, "Published with a certificate")
    };
    make(status, summary)
        .fact("Logo", logo)
        .fact("Certificate", mark)
        .fact("DMARC policy", p)
        .fact("Record", record)
        .advice("Mailbench checks the record only. It doesn’t download the logo or certificate.")
}
pub async fn mail_apps(dns: &Dns, domain: &str) -> Finding {
    let start = Instant::now();
    let services = [
        ("_submissions._tcp", "Sending (TLS)"),
        ("_submission._tcp", "Sending"),
        ("_imaps._tcp", "IMAP (TLS)"),
        ("_imap._tcp", "IMAP"),
        ("_pop3s._tcp", "POP (TLS)"),
        ("_autodiscover._tcp", "Outlook setup"),
        ("_jmap._tcp", "JMAP"),
        ("_caldavs._tcp", "Calendars"),
        ("_carddavs._tcp", "Contacts"),
    ];
    let found = join_all(
        services
            .iter()
            .map(|(s, _)| dns.resolver.srv_lookup(absolute(&format!("{s}.{domain}")))),
    )
    .await;
    let hosts = [
        ("autoconfig", "Thunderbird setup"),
        ("autodiscover", "Outlook setup"),
    ];
    let names = join_all(
        hosts
            .iter()
            .map(|(h, _)| dns.resolver.lookup_ip(absolute(&format!("{h}.{domain}")))),
    )
    .await;
    let mut rows = vec![];
    for ((service, label), answer) in services.iter().zip(found) {
        for r in answer.iter().flat_map(|a| a.iter()) {
            let target = r.target().to_utf8();
            let value = if target == "." {
                "not offered".into()
            } else {
                format!("{}:{}", target.trim_end_matches('.'), r.port())
            };
            rows.push((
                "SRV",
                format!("{label}: {value}"),
                format!("{service}.{domain}"),
            ));
        }
    }
    for ((host, label), answer) in hosts.iter().zip(names) {
        if let Ok(a) = answer {
            rows.push((
                "host",
                format!("{label}: {host}.{domain}"),
                a.iter()
                    .take(3)
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
    }
    let mut out = Finding::titled(
        "mail-apps",
        "Mail App Setup",
        domain,
        Status::Info,
        if rows.is_empty() {
            "No automatic setup published. People type server names by hand".into()
        } else {
            format!(
                "{} found",
                count(rows.len(), "setup record", "setup records")
            )
        },
    )
    .timed(start);
    for (tag, value, detail) in rows {
        out = out.row(tag, value, detail);
    }
    out
}

// MARK: Record builder

#[derive(Default)]
pub struct Plan {
    pub ips: Vec<String>,
    pub includes: Vec<String>,
    pub mx: bool,
    pub policy: String,
    pub report_to: Option<String>,
    pub mta_sts_hosts: Vec<String>,
}
pub fn build(domain: &str, plan: &Plan) -> Result<Vec<Finding>> {
    let is_domain = |d: &str| {
        pattern!(r"(?i)^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$").is_match(d)
    };
    if !is_domain(domain) {
        bail!("“{domain}” isn’t a valid domain");
    }
    let mut spf = vec!["v=spf1".to_string()];
    if plan.mx {
        spf.push("mx".into());
    }
    for ip in &plan.ips {
        let Some((address, _)) = range(ip) else {
            bail!("“{ip}” isn’t a valid IP address or range")
        };
        spf.push(format!("ip{}:{ip}", if address.is_ipv4() { 4 } else { 6 }));
    }
    for include in &plan.includes {
        if !is_domain(include) {
            bail!("“{include}” isn’t a valid domain to include");
        }
        spf.push(format!("include:{include}"));
    }
    // With no senders, "-all" is the correct record for a domain that sends no mail.
    let silent = spf.len() == 1;
    spf.push(if silent { "-all" } else { "~all" }.into());
    let spf = spf.join(" ");
    auth::validate_spf(&spf)?;
    let mut dmarc = format!("v=DMARC1; p={}", plan.policy);
    if let Some(to) = &plan.report_to {
        if !pattern!(r"^[^\s@,;!]+@[^\s@,;!]+$").is_match(to) || !is_domain(domain_of(to)) {
            bail!("“{to}” isn’t a valid report address");
        }
        dmarc.push_str(&format!("; rua=mailto:{to}"));
    }
    auth::validate_dmarc(&dmarc)?;
    let record = |title: &str, name: &str, value: &str, why: &str| {
        Finding::titled("records", title, name, Status::Info, why)
            .fact("Type", "TXT")
            .fact("Name", name)
            .with("output", value.into())
    };
    let mut first = record(
        "SPF Record",
        domain,
        &spf,
        if silent {
            "Says that this domain never sends mail"
        } else {
            "Lists who may send mail for this domain"
        },
    )
    .advice("A domain can have only one SPF record. Merge this with any record already there.");
    if spf.len() > 255 {
        first = first.advice("This is over 255 characters. Your DNS provider must split it into several quoted strings.");
    }
    let mut second = record(
        "DMARC Record",
        &format!("_dmarc.{domain}"),
        &dmarc,
        match plan.policy.as_str() {
            "none" => "Watches without blocking anything",
            "quarantine" => "Sends failing mail to spam",
            _ => "Tells receivers to refuse failing mail",
        },
    );
    match &plan.report_to {
        Some(to) if !same_org(domain_of(to), domain) => second = second.advice(&format!("Reports go to another domain. Its owner must publish the TXT record “v=DMARC1” at {domain}._report._dmarc.{}.", domain_of(to))),
        None => second = second.advice("Add a report address to see who sends as your domain."),
        _ => {}
    }
    if plan.policy != "none" {
        second = second.advice(
            "Check your DMARC reports first. Any service that isn’t set up yet will lose mail.",
        );
    }
    let mut out = vec![first, second];
    if let Some(to) = &plan.report_to {
        out.push(record(
            "TLS Reporting Record",
            &format!("_smtp._tls.{domain}"),
            &format!("v=TLSRPTv1; rua=mailto:{to}"),
            "Asks for reports when encryption fails",
        ));
    }
    if !plan.mta_sts_hosts.is_empty() {
        for host in &plan.mta_sts_hosts {
            if !is_domain(host.trim_start_matches("*.")) {
                bail!("“{host}” isn’t a valid mail server name");
            }
        }
        let id = chrono::Utc::now().format("%Y%m%d%H%M%S");
        out.push(
            record(
                "MTA-STS Record",
                &format!("_mta-sts.{domain}"),
                &format!("v=STSv1; id={id}"),
                "Announces the policy file below",
            )
            .advice("Change the id every time you change the policy file."),
        );
        let hosts: String = plan
            .mta_sts_hosts
            .iter()
            .map(|h| format!("mx: {h}\n"))
            .collect();
        out.push(
            Finding::titled(
                "records",
                "MTA-STS Policy File",
                domain,
                Status::Info,
                "Serve this file over HTTPS",
            )
            .fact(
                "Address",
                format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"),
            )
            .with(
                "output",
                format!("version: STSv1\nmode: testing\n{hosts}max_age: 604800\n").into(),
            )
            .advice("Start with testing. Change it to enforce once TLS reports are clean."),
        );
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn understands_ranges() {
        let r = |s| range(s).unwrap();
        assert!(contains(r("192.0.2.0/24"), r("192.0.2.9")));
        assert!(!contains(r("192.0.2.9"), r("192.0.2.0/24")));
        assert!(contains(r("0.0.0.0/0"), r("1.1.1.1")));
        assert!(
            contains(r("2001:db8::/32"), r("2001:db8:1::/48"))
                && !contains(r("0.0.0.0/0"), r("::1"))
        );
        assert!(range("192.0.2.0/33").is_none() && range("x").is_none());
    }
    #[test]
    fn matches_policy_hosts() {
        assert!(
            covers("*.example.com", "MX.example.com") && covers("mx.example.com", "mx.example.com")
        );
        assert!(
            !covers("*.example.com", "a.b.example.com") && !covers("*.example.com", "example.com")
        );
        assert_eq!(
            policy_lines("version: STSv1\r\nmode: enforce\r\n")[1],
            ("mode".into(), "enforce".into())
        );
    }
    #[test]
    fn builds_valid_records() {
        let plan = Plan {
            ips: vec!["192.0.2.0/24".into(), "2001:db8::1".into()],
            includes: vec!["_spf.example.net".into()],
            policy: "none".into(),
            report_to: Some("d@reports.example".into()),
            mta_sts_hosts: vec!["mx.example.com".into()],
            mx: true,
        };
        let f = build("example.com", &plan).unwrap();
        assert_eq!(
            f[0].evidence["output"],
            "v=spf1 mx ip4:192.0.2.0/24 ip6:2001:db8::1 include:_spf.example.net ~all"
        );
        assert_eq!(
            f[1].evidence["output"],
            "v=DMARC1; p=none; rua=mailto:d@reports.example"
        );
        assert!(f[1].next_steps[0].contains("example.com._report._dmarc.reports.example"));
        assert_eq!(f.len(), 5);
        let quiet = Plan {
            policy: "reject".into(),
            ..Default::default()
        };
        assert_eq!(
            build("example.com", &quiet).unwrap()[0].evidence["output"],
            "v=spf1 -all"
        );
        assert!(build("bad domain", &quiet).is_err());
        assert!(build(
            "example.com",
            &Plan {
                ips: vec!["1.2.3.4 +all".into()],
                policy: "none".into(),
                ..Default::default()
            }
        )
        .is_err());
        assert!(build(
            "example.com",
            &Plan {
                report_to: Some("a@b.c; p=none".into()),
                policy: "none".into(),
                ..Default::default()
            }
        )
        .is_err());
    }
}
