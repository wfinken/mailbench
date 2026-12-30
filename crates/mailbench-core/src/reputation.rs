//! Blocklists, network ownership and domain age. These lookups tell outside services which
//! address or domain is being checked.
use crate::{
    dns::{absolute, reverse_name, Dns, Negative},
    domain::fetch,
    pattern,
    text::*,
    Finding, Status,
};
use futures_util::future::join_all;
use serde_json::Value;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

struct List {
    name: &'static str,
    zone: &'static str,
    /// An entry the operator always lists. If it's missing, the list isn't answering us.
    canary: &'static str,
    /// Large lists that many receivers use.
    major: bool,
    help: &'static str,
}
const fn list(
    name: &'static str,
    zone: &'static str,
    canary: &'static str,
    major: bool,
    help: &'static str,
) -> List {
    List {
        name,
        zone,
        canary,
        major,
        help,
    }
}
const IP_LISTS: &[List] = &[
    list(
        "Spamhaus ZEN",
        "zen.spamhaus.org",
        "2.0.0.127",
        true,
        "https://check.spamhaus.org",
    ),
    list(
        "SpamCop",
        "bl.spamcop.net",
        "2.0.0.127",
        true,
        "https://www.spamcop.net/bl.shtml",
    ),
    list(
        "Barracuda",
        "b.barracudacentral.org",
        "2.0.0.127",
        true,
        "https://www.barracudacentral.org/lookups",
    ),
    list(
        "PSBL",
        "psbl.surriel.com",
        "2.0.0.127",
        false,
        "https://psbl.org",
    ),
    list(
        "Mailspike",
        "bl.mailspike.net",
        "2.0.0.127",
        false,
        "https://mailspike.io",
    ),
    list(
        "DroneBL",
        "dnsbl.dronebl.org",
        "2.0.0.127",
        false,
        "https://dronebl.org/lookup",
    ),
    list(
        "UCEPROTECT 1",
        "dnsbl-1.uceprotect.net",
        "2.0.0.127",
        false,
        "https://www.uceprotect.net/en/rblcheck.php",
    ),
];
const DOMAIN_LISTS: &[List] = &[
    list(
        "Spamhaus DBL",
        "dbl.spamhaus.org",
        "dbltest.com",
        true,
        "https://check.spamhaus.org",
    ),
    list(
        "SURBL",
        "multi.surbl.org",
        "test.surbl.org",
        true,
        "https://surbl.org/surbl-analysis",
    ),
    list(
        "URIBL",
        "multi.uribl.com",
        "test.uribl.com",
        true,
        "https://admin.uribl.com",
    ),
];
enum Answer {
    Listed(Vec<Ipv4Addr>),
    Clean,
    Refused,
    Failed(String),
}
/// Asks one list about one name.
async fn ask(dns: &Dns, name: String) -> Answer {
    match dns.resolver.ipv4_lookup(absolute(&name)).await {
        Ok(a) => {
            let codes: Vec<Ipv4Addr> = a.iter().map(|r| r.0).collect();
            // Real listings are in 127.0.0.0/8. 127.255.255.x and 127.0.0.1 mean "query refused",
            // (except at DroneBL, whose test entry is 127.0.0.1), and anything outside means a dead list or a DNS service that rewrites answers.
            if codes.iter().any(|c| {
                let o = c.octets();
                o[0] != 127
                    || (o[1] == 255 && o[2] == 255)
                    || (*c == Ipv4Addr::LOCALHOST && !name.ends_with("dronebl.org"))
            }) {
                Answer::Refused
            } else {
                Answer::Listed(codes)
            }
        }
        Err(e) if Negative::of(&e).is_some() => Answer::Clean,
        Err(e) => Answer::Failed(e.to_string()),
    }
}
fn meaning(list: &List, codes: &[Ipv4Addr]) -> (bool, String) {
    let shown = codes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if !list.zone.starts_with("zen") {
        return (true, shown);
    }
    let last: Vec<u8> = codes.iter().map(|c| c.octets()[3]).collect();
    let mut kinds = vec![];
    if last.contains(&2) {
        kinds.push("SBL: known spam source");
    }
    if last.contains(&3) {
        kinds.push("CSS: sends low-quality or spam mail");
    }
    if last.iter().any(|c| (4..=7).contains(c)) {
        kinds.push("XBL: hacked or infected device");
    }
    if last.contains(&9) {
        kinds.push("DROP: criminal network");
    }
    let bad = !kinds.is_empty();
    if last.iter().any(|c| matches!(c, 10 | 11)) {
        kinds.push("PBL: a home or office address that shouldn’t send mail directly");
    }
    (bad, format!("{} ({shown})", kinds.join("; ")))
}
async fn blocklists(dns: &Dns, target: &str, query: &str, lists: &[List]) -> Finding {
    let start = Instant::now();
    let answers = join_all(lists.iter().map(|l| async move {
        tokio::join!(
            ask(dns, format!("{query}.{}", l.zone)),
            ask(dns, format!("{}.{}", l.canary, l.zone))
        )
    }))
    .await;
    let (mut rows, mut listed, mut major, mut policy, mut clean) = (vec![], 0, 0, 0, 0);
    let mut help = vec![];
    for (l, (answer, canary)) in lists.iter().zip(answers) {
        let working = matches!(canary, Answer::Listed(_));
        rows.push(match answer {
            Answer::Listed(codes) if working => {
                let (bad, why) = meaning(l, &codes);
                if bad {
                    listed += 1;
                    major += usize::from(l.major);
                    help.push(l.help);
                } else {
                    policy += 1;
                }
                (
                    if bad { 0 } else { 1 },
                    if bad { "LISTED" } else { "policy" },
                    l.name,
                    why,
                )
            }
            Answer::Clean if working => {
                clean += 1;
                (3, "clear", l.name, String::new())
            }
            Answer::Failed(e) => (2, "no answer", l.name, e),
            _ => (
                2,
                "no answer",
                l.name,
                "refuses lookups from this DNS resolver, so the result is unknown".into(),
            ),
        });
    }
    rows.sort_by_key(|r| r.0);
    let unknown = lists.len() - listed - policy - clean;
    let mut summary = if listed > 0 {
        format!("Listed on {}", count(listed, "blocklist", "blocklists"))
    } else if clean + policy == 0 {
        "No blocklist answered, so the result is unknown".into()
    } else {
        format!(
            "Not listed on the {} that answered",
            count(clean + policy, "blocklist", "blocklists")
        )
    };
    if unknown > 0 && clean + listed + policy > 0 {
        summary.push_str(&format!("; {unknown} unknown"));
    }
    let status = if major > 0 {
        Status::Fail
    } else if listed > 0 || policy > 0 || unknown > 0 {
        Status::Warn
    } else {
        Status::Pass
    };
    let mut out = Finding::titled("blocklists", "Blocklists", target, status, summary)
        .timed(start)
        .fact("DNS resolver", &dns.label);
    for (_, tag, name, why) in rows {
        out = out.row(tag, name, why);
    }
    if listed > 0 {
        out = out.advice(
            "Find and fix the cause first, or you’ll be listed again. Then ask to be removed:",
        );
        for h in help {
            out = out.advice(h);
        }
    }
    if policy > 0 {
        out = out.advice("A policy listing is normal for home connections. Send through your provider’s mail server instead.");
    }
    if unknown > 0 {
        out = out.advice("Many lists refuse public DNS services such as 8.8.8.8 and 1.1.1.1. Use your own or your provider’s DNS resolver instead (--resolver).");
    }
    out
}
fn looks_dynamic(host: &str, ip: IpAddr) -> bool {
    let host = host.to_lowercase();
    if pattern!(r"(^|[.-])(dyn|dynamic|dhcp|pool|ppp|dsl|adsl|cable|broadband|dialup|res|residential|customer|client|cust|home|fios|hsd\d)([.\d-]|$)").is_match(&host) { return true; }
    let IpAddr::V4(v4) = ip else { return false };
    let o = v4.octets().map(|b| b.to_string());
    let first = host.split('.').take(4).collect::<Vec<_>>().join("-");
    let numbers: Vec<_> = first
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty())
        .map(|n| n.trim_start_matches('0'))
        .collect();
    numbers.windows(4).any(|w| {
        (0..4).all(|i| w[i] == o[i].trim_start_matches('0'))
            || (0..4).all(|i| w[i] == o[3 - i].trim_start_matches('0'))
    })
}
async fn network(dns: &Dns, ip: IpAddr) -> Finding {
    let start = Instant::now();
    let target = ip.to_string();
    let reversed = reversed(ip);
    let zone = if ip.is_ipv4() {
        "origin.asn.cymru.com"
    } else {
        "origin6.asn.cymru.com"
    };
    let lookup = format!("{reversed}.{zone}");
    let (origin, names) = tokio::join!(dns.txt(&lookup), dns.resolver.reverse_lookup(ip));
    let hosts: Vec<String> = names
        .map(|n| {
            n.iter()
                .map(|h| h.to_utf8().trim_end_matches('.').to_string())
                .collect()
        })
        .unwrap_or_default();
    let record = match origin {
        Ok(r) => r.into_iter().next().unwrap_or_default(),
        Err(e) if Negative::from_error(&e).is_some() => {
            return Finding::titled(
                "network",
                "Network",
                &target,
                Status::Warn,
                "No network announces this address",
            )
            .timed(start)
        }
        Err(e) => {
            return Finding::titled(
                "network",
                "Network",
                &target,
                Status::Error,
                format!("Couldn’t look up the network: {e}"),
            )
            .timed(start)
        }
    };
    let f: Vec<&str> = record.split('|').map(str::trim).collect();
    let at = |i: usize| f.get(i).copied().unwrap_or("");
    let asn = at(0).split_whitespace().next().unwrap_or("");
    let owner = dns
        .txt(&format!("AS{asn}.asn.cymru.com"))
        .await
        .ok()
        .and_then(|r| {
            r.first()
                .and_then(|r| r.rsplit('|').next())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    let dynamic = hosts.iter().any(|h| looks_dynamic(h, ip));
    let mut out = Finding::titled(
        "network",
        "Network",
        &target,
        if dynamic { Status::Warn } else { Status::Info },
        if dynamic {
            "The host name looks like a home or dynamic connection".into()
        } else if owner.is_empty() {
            format!("AS{asn}")
        } else {
            owner.clone()
        },
    )
    .timed(start)
    .fact("Owner", owner)
    .fact("AS number", format!("AS{asn}"))
    .fact("Range", at(1))
    .fact("Registered in", at(2))
    .fact("Registry", at(3).to_uppercase())
    .fact("Allocated", at(4))
    .fact(
        "Host name",
        if hosts.is_empty() {
            "none".into()
        } else {
            hosts.join("\n")
        },
    );
    if dynamic {
        out = out.advice("Many receivers refuse mail from addresses like this. Ask the provider for a static address and a custom PTR record.");
    }
    out
}
fn reversed(ip: IpAddr) -> String {
    reverse_name(ip)
        .trim_end_matches('.')
        .trim_end_matches(".in-addr.arpa")
        .trim_end_matches(".ip6.arpa")
        .to_string()
}
async fn registration(domain: &str, timeout: Duration) -> Finding {
    let start = Instant::now();
    let make = |status, summary: String| {
        Finding::titled("registration", "Registration", domain, status, summary).timed(start)
    };
    let data: Value = match fetch(&format!("https://rdap.org/domain/{domain}"), true, timeout).await.and_then(|t| Ok(serde_json::from_str(&t)?)) {
        Ok(v) => v,
        Err(e) if e.to_string().contains("404") => return make(Status::Skip, "No registration data. The domain isn’t registered, or its registry doesn’t publish any".into()),
        Err(e) => return make(Status::Skip, "Registration data isn’t available right now".into()).fact("Error", format!("{e:#}")),
    };
    let event = |name: &str| {
        data["events"]
            .as_array()?
            .iter()
            .find(|e| e["eventAction"] == name)?["eventDate"]
            .as_str()
            .and_then(|d| chrono::DateTime::parse_from_rfc3339(d).ok())
    };
    let now = chrono::Utc::now();
    let created = event("registration").map(|d| (now - d.to_utc()).num_days());
    let left = event("expiration").map(|d| (d.to_utc() - now).num_days());
    let registrar = data["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| {
            e["roles"]
                .as_array()
                .is_some_and(|r| r.contains(&"registrar".into()))
        })
        .and_then(|e| {
            e["vcardArray"][1]
                .as_array()?
                .iter()
                .find(|v| v[0] == "fn")?[3]
                .as_str()
        })
        .unwrap_or("");
    let age = |days: i64| {
        if days < 60 {
            format!("{days} days")
        } else if days < 730 {
            format!("{} months", days / 30)
        } else {
            format!("{} years", days / 365)
        }
    };
    let shown = |name: &str| {
        event(name)
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default()
    };
    let (status, summary) = match (created, left) {
        (_, Some(l)) if l < 0 => (Status::Fail, "The registration has expired".into()),
        (Some(c), _) if c < 30 => (Status::Warn, format!("Registered only {} ago", age(c))),
        (_, Some(l)) if l < 30 => (Status::Warn, format!("The registration ends in {l} days")),
        (Some(c), _) => (Status::Pass, format!("Registered {} ago", age(c))),
        _ => (
            Status::Info,
            "The registry doesn’t publish a registration date".into(),
        ),
    };
    let out = make(status, summary)
        .fact("Registered", shown("registration"))
        .fact("Expires", shown("expiration"))
        .fact("Changed", shown("last changed"))
        .fact("Registrar", registrar);
    if created.is_some_and(|c| c < 30) {
        out.advice("Receivers distrust new domains. Start with a little mail and build up slowly.")
    } else {
        out
    }
}
pub async fn check(dns: &Dns, target: &str, timeout: Duration) -> Vec<Finding> {
    let target = target.trim().trim_end_matches('.').to_lowercase();
    if let Ok(ip) = target.parse::<IpAddr>() {
        if is_private(ip) {
            return vec![Finding::titled(
                "blocklists",
                "Blocklists",
                &target,
                Status::Skip,
                "This is a private address. Check the public address that receivers see",
            )];
        }
        let query = reversed(ip);
        let (a, b, c) = tokio::join!(
            blocklists(dns, &target, &query, IP_LISTS),
            network(dns, ip),
            dns.ptr(ip)
        );
        return vec![a, b, c];
    }
    let org = org_domain(&target);
    let (a, b) = tokio::join!(
        blocklists(dns, &target, &org, DOMAIN_LISTS),
        registration(&org, timeout)
    );
    vec![a, b]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognizes_home_connections() {
        let ip = "203.0.113.45".parse().unwrap();
        for host in [
            "c-203-0-113-45.hsd1.ca.example.net",
            "45.113.0.203.isp.example",
            "pool-7.example.net",
            "dsl.example.net",
        ] {
            assert!(looks_dynamic(host, ip), "{host}");
        }
        for host in [
            "mail.example.com",
            "mta-45.example.com",
            "resend.example.com",
            "o1.ptr.example.com",
        ] {
            assert!(!looks_dynamic(host, ip), "{host}");
        }
    }
    #[test]
    fn separates_policy_from_spam_listings() {
        assert!(!meaning(&IP_LISTS[0], &["127.0.0.10".parse().unwrap()]).0);
        assert!(
            meaning(
                &IP_LISTS[0],
                &["127.0.0.10".parse().unwrap(), "127.0.0.4".parse().unwrap()]
            )
            .0
        );
    }
    #[test]
    fn reverses_addresses() {
        assert_eq!(reversed("192.0.2.1".parse().unwrap()), "1.2.0.192");
        assert!(reversed("2001:db8::1".parse().unwrap()).starts_with("1.0.0.0"));
    }
}
