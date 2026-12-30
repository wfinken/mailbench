//! Security and policy checks for a mail server you run or are allowed to test.
use crate::{
    dns::{absolute, Dns},
    smtp::{self, Connection, SmtpOptions, TlsMode},
    text::*,
    Finding, Status,
};
use anyhow::{bail, Result};
use futures_util::future::join_all;
use serde_json::json;
use std::{future::Future, time::Duration};
use tokio::io::AsyncWriteExt;

pub struct Plan<'a> {
    /// A domain the server receives mail for.
    pub domain: Option<&'a str>,
    /// A mailbox that may receive a few tiny test messages.
    pub recipient: Option<&'a str>,
    /// An outside address the server shouldn't accept mail for.
    pub relay_to: &'a str,
}
async fn limited<T>(o: &SmtpOptions, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(o.timeout_secs), work)
        .await
        .map_err(|_| anyhow::anyhow!("The server took too long to answer"))?
}
async fn open(o: &SmtpOptions) -> Result<(Connection, Vec<String>)> {
    let mut c = Connection::new();
    let extensions = limited(o, c.greet(o)).await?;
    Ok((c, extensions))
}
fn offers(extensions: &[String], name: &str) -> bool {
    extensions.iter().any(|e| {
        e.get(4..).is_some_and(|v| {
            v.split_whitespace()
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case(name))
        })
    })
}
/// One envelope, stopped before any message is sent. Gives the deciding reply and whether it was for the recipient.
async fn envelope(o: &SmtpOptions, from: &str, to: &str) -> Result<(u16, String, bool)> {
    let (mut c, _) = open(o).await?;
    limited(o, async {
        let (code, lines) = c.command(&format!("MAIL FROM:<{from}>"), false).await?;
        let out = if code / 100 == 2 {
            let (code, lines) = c.command(&format!("RCPT TO:<{to}>"), false).await?;
            (code, lines.join(" "), true)
        } else {
            (code, lines.join(" "), false)
        };
        let _ = c.command("QUIT", false).await;
        Ok(out)
    })
    .await
}
pub async fn run(options: &SmtpOptions, plan: &Plan<'_>) -> Result<Vec<Finding>> {
    for text in [plan.domain, plan.recipient, Some(plan.relay_to)]
        .into_iter()
        .flatten()
    {
        smtp::single_line(text)?;
        if text.contains(['<', '>', ' ']) {
            bail!("“{text}” isn’t a valid address or domain");
        }
    }
    let target = format!("{}:{}", options.host, options.port);
    // Policy checks shouldn't fail because of a certificate; the first finding covers that.
    let mut o = options.clone();
    o.no_verify = true;
    if o.tls != TlsMode::Implicit {
        o.tls = TlsMode::Off;
    }
    let extensions = match open(&o).await {
        Ok((mut c, e)) => {
            let _ = limited(&o, c.command("QUIT", false)).await;
            e
        }
        Err(e) => {
            return Ok(vec![Finding::titled(
                "probe",
                "Connection",
                &target,
                Status::Error,
                format!("Couldn’t start an SMTP session: {e:#}"),
            )])
        }
    };
    let starttls = offers(&extensions, "STARTTLS");
    let plain = o.clone();
    if starttls {
        o.tls = TlsMode::Starttls;
    }
    let mut out = vec![smtp::run(options, None).await];
    let (a, b, c, d) = tokio::join!(
        relay(&o, &target, plan),
        names(&o, &target),
        injection(&plain, &target, starttls),
        old_tls(&plain, &target, starttls)
    );
    out.extend([a, b, c, d]);
    if let Some(domain) = plan.domain {
        out.push(recipients(&o, &target, domain).await);
    }
    out.push(smuggling(&o, &target, plan.recipient).await);
    Ok(out)
}
async fn relay(o: &SmtpOptions, target: &str, plan: &Plan<'_>) -> Finding {
    let mut cases = vec![
        ("probe@example.com".to_string(), "outside sender"),
        (String::new(), "empty sender"),
    ];
    if let Some(domain) = plan.domain {
        cases.push((format!("postmaster@{domain}"), "forged local sender"));
    }
    let mut rows = vec![];
    let (mut accepted, mut refused) = (0, 0);
    for (from, label) in &cases {
        let (tag, detail) = match envelope(o, from, plan.relay_to).await {
            Ok((code, text, true)) if code / 100 == 2 => {
                accepted += 1;
                ("OPEN", text)
            }
            Ok((code, text, true)) if code / 100 == 5 => {
                refused += 1;
                ("refused", text)
            }
            Ok((_, text, true)) => ("unclear", text),
            Ok((_, text, false)) => ("unclear", format!("sender refused first: {text}")),
            Err(e) => ("unclear", format!("{e:#}")),
        };
        rows.push((tag, format!("{label} → {}", plan.relay_to), detail));
    }
    let (status, summary) = if accepted > 0 {
        (
            Status::Fail,
            "The server accepts mail for outside recipients from this computer",
        )
    } else if refused > 0 {
        (Status::Pass, "Refuses to relay to outside recipients")
    } else {
        (Status::Warn, "No clear answer")
    };
    let mut f = Finding::titled("probe.relay", "Open Relay", target, status, summary);
    for (tag, value, detail) in rows {
        f = f.row(tag, value, detail);
    }
    if accepted > 0 {
        f.advice("This is normal only if your network is trusted by this server. Repeat the test from an outside network. An open relay will be abused within hours.").advice("No message was sent. Some servers accept here and refuse later.")
    } else {
        f.advice("No message was sent. For a firmer answer, give an outside address of your own (--relay-to).")
    }
}
async fn names(o: &SmtpOptions, target: &str) -> Finding {
    let made_up = format!(
        "mailbench-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let commands = [
        "VRFY postmaster".to_string(),
        format!("VRFY {made_up}"),
        "EXPN postmaster".into(),
    ];
    let replies: Result<Vec<_>> = async {
        let (mut c, _) = open(o).await?;
        let mut replies = vec![];
        for command in &commands {
            replies.push(limited(o, c.command(command, false)).await?);
        }
        let _ = limited(o, c.command("QUIT", false)).await;
        Ok(replies)
    }
    .await;
    let replies = match replies {
        Ok(r) => r,
        Err(e) => {
            return Finding::titled(
                "probe.names",
                "Address Harvesting",
                target,
                Status::Warn,
                format!("No clear answer: {e:#}"),
            )
        }
    };
    // The same answer for real and made-up names reveals nothing.
    let vrfy = matches!(replies[0].0, 250 | 251) && !matches!(replies[1].0, 250 | 251)
        || (replies[0].0 == 252 && matches!(replies[1].0, 550 | 551));
    let expn = replies[2].0 == 250;
    let mut f = Finding::titled(
        "probe.names",
        "Address Harvesting",
        target,
        if vrfy || expn {
            Status::Warn
        } else {
            Status::Pass
        },
        if vrfy || expn {
            "VRFY or EXPN reveals which addresses exist"
        } else {
            "VRFY and EXPN reveal nothing"
        },
    );
    for (command, (code, lines)) in commands.iter().zip(&replies) {
        f = f.row(code, command, lines.join(" "));
    }
    if vrfy || expn {
        f.advice("Turn off VRFY and EXPN. In Postfix, set disable_vrfy_command = yes.")
    } else {
        f
    }
}
/// Sends a harmless NOOP in the same packet as STARTTLS. A safe server throws it away (CVE-2011-0411).
async fn injection(plain: &SmtpOptions, target: &str, starttls: bool) -> Finding {
    let make = |status, summary: String| {
        Finding::titled(
            "probe.injection",
            "STARTTLS Injection",
            target,
            status,
            summary,
        )
    };
    if !starttls {
        return make(Status::Skip, "The server doesn’t offer STARTTLS".into());
    }
    let result: Result<bool> = async {
        let (mut c, _) = open(plain).await?;
        limited(plain, async {
            if let Some(stream) = c.stream.as_mut() {
                stream.write_all(b"STARTTLS\r\nNOOP\r\n").await?;
                stream.flush().await?;
            }
            let (code, _) = c.reply().await?;
            if code != 220 {
                bail!("STARTTLS was refused with {code}");
            }
            // Refusing the handshake after extra input is also a safe answer.
            if c.upgrade(plain).await.is_err() {
                return Ok(false);
            }
            Ok(matches!(
                tokio::time::timeout(Duration::from_secs(2), c.reply()).await,
                Ok(Ok(_))
            ))
        })
        .await
    }
    .await;
    match result {
        Ok(true) => make(Status::Fail, "Commands sent before encryption are run after it".into()).advice("An attacker on the network could slip commands into a secure session. Update the mail server software."),
        Ok(false) => make(Status::Pass, "Commands sent before encryption are ignored".into()),
        Err(e) => make(Status::Warn, format!("No clear answer: {e:#}")),
    }
}
async fn old_tls(plain: &SmtpOptions, target: &str, starttls: bool) -> Finding {
    use native_tls::Protocol::{Tlsv10, Tlsv11};
    let make = |status, summary: &str| {
        Finding::titled("probe.tls", "Old TLS Versions", target, status, summary)
    };
    if !starttls {
        return make(Status::Skip, "Only checked on servers that offer STARTTLS");
    }
    let mut accepted = vec![];
    for (version, name) in [(Tlsv10, "TLS 1.0"), (Tlsv11, "TLS 1.1")] {
        let ok: Result<()> = async {
            let (mut c, _) = open(plain).await?;
            limited(plain, async {
                let (code, _) = c.command("STARTTLS", false).await?;
                if code != 220 {
                    bail!("refused");
                }
                c.upgrade_with(plain, version, Some(version)).await
            })
            .await
        }
        .await;
        if ok.is_ok() {
            accepted.push(name);
        }
    }
    if accepted.is_empty() {
        make(Status::Info, "TLS 1.0 and 1.1 didn’t connect").advice("Some computers can’t offer these versions themselves, so this isn’t proof that the server refuses them.")
    } else {
        make(Status::Warn, &format!("Still accepts {}", accepted.join(" and "))).advice("Both versions are obsolete. Require TLS 1.2 or newer, unless you must receive from very old servers.")
    }
}
async fn recipients(o: &SmtpOptions, target: &str, domain: &str) -> Finding {
    let made_up = format!(
        "mailbench-{}@{domain}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let postmaster = format!("postmaster@{domain}");
    let (a, b) = tokio::join!(envelope(o, "", &postmaster), envelope(o, "", &made_up));
    let class = |r: &Result<(u16, String, bool)>| r.as_ref().map(|r| r.0 / 100).unwrap_or(0);
    let text = |r: Result<(u16, String, bool)>| r.map(|r| r.1).unwrap_or_else(|e| format!("{e:#}"));
    let bounces = !matches!(&a, Ok((code, _, false)) if code / 100 == 5);
    let (post, fake) = (class(&a), class(&b));
    let (status, summary) = match (post, fake) {
        (2, 5) => (
            Status::Pass,
            "Accepts postmaster and bounces, and refuses unknown addresses",
        ),
        (_, 2) => (Status::Warn, "Accepts addresses that don’t exist"),
        (5, _) if !bounces => (Status::Fail, "Refuses the empty sender that bounces use"),
        (5, _) => (
            Status::Fail,
            "Refuses mail for postmaster, which every domain must accept",
        ),
        _ => (
            Status::Warn,
            "No clear answer. The server may be greylisting",
        ),
    };
    let f = Finding::titled(
        "probe.recipients",
        "Recipient Checks",
        target,
        status,
        summary,
    )
    .row(post * 100, format!("<> → {postmaster}"), text(a))
    .row(fake * 100, format!("<> → {made_up}"), text(b));
    if fake == 2 {
        f.advice("Refuse unknown recipients during the session. Otherwise the server bounces spam to innocent people later. A deliberate catch-all is fine.")
    } else {
        f
    }
}
/// Ends a message with a malformed marker and stops there. A safe server keeps waiting or refuses,
/// so nothing is delivered. A vulnerable one accepts the message (CVE-2023-51764 and relatives).
async fn smuggling(o: &SmtpOptions, target: &str, recipient: Option<&str>) -> Finding {
    let make = |status, summary: String| {
        Finding::titled("probe.smuggling", "SMTP Smuggling", target, status, summary)
    };
    let Some(to) = recipient else {
        return make(
            Status::Skip,
            "Not checked. Give a test mailbox (--to) to include it".into(),
        );
    };
    let (mut rows, mut open_to, mut safe) = (vec![], 0, 0);
    let markers = [
        ("\n.\n", "LF . LF"),
        ("\n.\r\n", "LF . CRLF"),
        ("\r\n.\n", "CRLF . LF"),
        ("\r\n.\r", "CRLF . CR"),
    ];
    let results = join_all(markers.iter().map(|(marker, name)| async move {
        let result: Result<Option<(u16, String)>> = async {
            let (mut c, _) = open(o).await?;
            limited(o, async {
                for command in [format!("MAIL FROM:<{to}>"), format!("RCPT TO:<{to}>")] {
                    let (code, lines) = c.command(&command, false).await?;
                    if code / 100 != 2 { bail!("{}", lines.join(" ")); }
                }
                let (code, lines) = c.command("DATA", false).await?;
                if code != 354 { bail!("{}", lines.join(" ")); }
                Ok(())
            }).await?;
            let date = chrono::Utc::now().to_rfc2822();
            let text = format!("From: <{to}>\r\nTo: <{to}>\r\nDate: {date}\r\nMessage-ID: <{}@mailbench.invalid>\r\nSubject: [MAILBENCH] SMTP smuggling test\r\n\r\nThis server accepted a message that ended with {name}.{marker}", uuid::Uuid::new_v4());
            if let Some(stream) = c.stream.as_mut() { stream.write_all(text.as_bytes()).await?; stream.flush().await?; }
            Ok(match tokio::time::timeout(Duration::from_secs(3), c.reply()).await { Ok(Ok((code, lines))) => Some((code, lines.join(" "))), _ => None })
        }.await;
        (*name, result)
    })).await;
    for (name, result) in results {
        rows.push(match result {
            Ok(Some((code, text))) if code / 100 == 2 => {
                open_to += 1;
                ("ACCEPTED", name, text)
            }
            Ok(Some((_, text))) => {
                safe += 1;
                ("refused", name, text)
            }
            Ok(None) => {
                safe += 1;
                ("ignored", name, "kept waiting for a proper ending".into())
            }
            Err(e) => ("unclear", name, format!("{e:#}")),
        });
    }
    let mut f = if open_to > 0 {
        make(Status::Fail, format!("Accepts {} as the end of a message", count(open_to, "malformed marker", "malformed markers"))).advice("Attackers can hide a second, forged message inside a real one. Update the server. In Postfix, set smtpd_forbid_bare_newline = normalize.")
    } else if safe == 4 {
        make(
            Status::Pass,
            "Only a proper ending finishes a message".into(),
        )
        .advice("Nothing was delivered by this check.")
    } else {
        make(Status::Warn, "No clear answer for every marker".into())
    };
    for (tag, name, text) in rows {
        f = f.row(tag, name, text);
    }
    f
}
/// Tests every mail server of a domain on each of its IPv4 and IPv6 addresses.
pub async fn every_mx(dns: &Dns, domain: &str, base: &SmtpOptions) -> Vec<Finding> {
    let mx = dns.mx(domain).await;
    let mut targets = vec![];
    for record in mx.evidence["records"].as_array().into_iter().flatten() {
        let host = record["host"]
            .as_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_string();
        // Look up each family by itself, because a combined lookup may return only one.
        let (v4, v6) = tokio::join!(
            dns.resolver.ipv4_lookup(absolute(&host)),
            dns.resolver.ipv6_lookup(absolute(&host))
        );
        targets.extend(
            v4.iter()
                .flat_map(|a| a.iter())
                .map(|a| (host.clone(), a.0.to_string())),
        );
        targets.extend(
            v6.iter()
                .flat_map(|a| a.iter())
                .map(|a| (host.clone(), a.0.to_string())),
        );
    }
    let total = targets.len();
    targets.truncate(16);
    let checks = join_all(targets.iter().map(|(host, ip)| async move {
        let o = SmtpOptions {
            host: ip.clone(),
            sni: Some(base.sni.clone().unwrap_or_else(|| host.clone())),
            ..base.clone()
        };
        let mut f = smtp::run(&o, None).await;
        f.target = format!("{host} [{ip}]");
        f.evidence["title"] = json!(if ip.contains(':') {
            "SMTP over IPv6"
        } else {
            "SMTP over IPv4"
        });
        if ip.contains(':') && f.status == Status::Error {
            f = f.advice("If every IPv6 address fails, this computer may not have IPv6.");
        }
        f
    }))
    .await;
    let mut out = vec![mx];
    out.extend(checks);
    if total > 16 {
        out[0]
            .next_steps
            .push(format!("Tested the first 16 of {total} addresses."));
    }
    if out.len() > 1 && out[1..].iter().all(|f| f.status == Status::Error) {
        out[0].next_steps.push(
            "No server could be reached. Many home and cloud networks block outgoing port 25."
                .into(),
        );
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::listen::{self, Behavior};
    #[tokio::test]
    async fn judges_the_built_in_server() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let server = listen::Options {
            bind: ([127, 0, 0, 1], port).into(),
            behavior: Behavior::Accept,
            delay: Duration::ZERO,
            count: None,
            duration: None,
            output: None,
            auth: false,
            identity: None,
        };
        let server = tokio::spawn(listen::run(server, false, std::future::pending()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let o = SmtpOptions {
            host: "127.0.0.1".into(),
            port,
            tls: TlsMode::Off,
            ..Default::default()
        };
        let plan = Plan {
            domain: Some("example.org"),
            recipient: Some("t@example.org"),
            relay_to: "probe@example.net",
        };
        let found = run(&o, &plan).await.unwrap();
        let status = |test: &str| found.iter().find(|f| f.test == test).map(|f| f.status);
        // It accepts any recipient by design, but only ends messages properly.
        assert_eq!(status("probe.relay"), Some(Status::Fail));
        assert_eq!(status("probe.names"), Some(Status::Pass));
        assert_eq!(status("probe.recipients"), Some(Status::Warn));
        assert_eq!(
            status("probe.smuggling"),
            Some(Status::Pass),
            "{:?}",
            found.last()
        );
        assert_eq!(status("probe.injection"), Some(Status::Skip));
        assert!(run(
            &o,
            &Plan {
                domain: Some("a>\r\nDATA"),
                ..plan
            }
        )
        .await
        .is_err());
        server.abort();
    }
}
