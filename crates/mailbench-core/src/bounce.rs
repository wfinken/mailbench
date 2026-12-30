//! Turns bounces, SMTP errors and abuse complaints into plain language.
use crate::{pattern, text::*, Finding, Status};
use mailparse::ParsedMail;

struct Meaning {
    summary: &'static str,
    advice: &'static str,
}
/// Wording that says more than the code does. Checked first, in order.
const PHRASES: &[(&str, &str, &str)] = &[
    (r"(?i)dmarc", "The receiver rejected it because DMARC failed", "Make SPF or DKIM pass for the same domain as the From address, then send again."),
    (r"(?i)(spf|sender policy)", "The receiver rejected it because of SPF", "Add the sending server to the domain’s SPF record."),
    (r"(?i)dkim", "The receiver rejected it because of its DKIM signature", "Check that the message is signed and that the published key matches."),
    (r"(?i)(unauthenticated|not authenticated|authentication (check|required by)|sender.{0,20}authenticat)", "The receiver rejected it because the sender isn’t authenticated", "Set up SPF and DKIM for the From domain."),
    (r"(?i)(spamhaus|spamcop|barracuda|sorbs|surbl|uribl|block ?list|black ?list|dnsbl|\brbl\b|banned sending ip|poor reputation)", "The sending server is on a blocklist or has a poor reputation", "Look up the sending IP’s reputation, fix the cause, then ask to be delisted."),
    (r"(?i)(reverse dns|\bptr\b|rdns)", "The sending server has no valid reverse DNS", "Ask the owner of the sending IP to publish a PTR record that resolves back to it."),
    (r"(?i)(relay(ing)? (access )?(denied|not permitted|not allowed)|unable to relay|not permitted to relay)", "That server doesn’t handle mail for this recipient’s domain", "Check the recipient domain’s MX records. If this is your own outgoing server, sign in before you send."),
    (r"(?i)(gr[ae]y ?list|try again later|temporarily deferred|resources temporarily)", "The receiver asked the sender to wait and retry", "Nothing to do yet. A normal mail server retries on its own."),
    (r"(?i)(rate ?limit|too many (messages|connections|recipients|emails)|unusual rate|throttl)", "The sender sent too much, too fast", "Slow down, then raise volume gradually."),
    (r"(?i)(quota|mailbox (is )?full|over ?quota|insufficient (system )?storage|out of storage)", "The recipient’s mailbox is full", "Try later, or reach the recipient another way."),
    (r"(?i)(user unknown|unknown user|no such (user|recipient|mailbox)|does not exist|doesn.t exist|mailbox (unavailable|not found)|recipient (address )?rejected|invalid recipient|address not found)", "The recipient’s address doesn’t exist", "Check the spelling. Remove the address from your lists."),
    (r"(?i)(account.{0,20}(disabled|inactive|suspended))", "The recipient’s account is turned off", "Remove the address from your lists."),
    (r"(?i)(message (size )?(is )?too (large|big)|exceeds? .{0,30}size|size limit)", "The message is too large for the receiver", "Send a link instead of an attachment."),
    (r"(?i)(spam|unsolicited|junk|content rejected|blocked.{0,30}content)", "The receiver judged the message to be spam", "Review the content, links and sending reputation."),
    (r"(?i)(starttls|must issue|encryption (required|needed)|requires tls)", "The receiver insists on an encrypted connection", "Turn on STARTTLS on the sending server."),
    (r"(?i)(host (or domain name )?not found|name service error|nxdomain|no mx|domain not found|null mx)", "The recipient’s domain can’t receive mail", "Check the domain’s spelling and its MX records."),
    (r"(?i)(connection (timed out|refused)|network is unreachable|no route to host|lost connection)", "The sending server couldn’t connect to the receiver", "Test the receiving server’s port 25 from the sending network."),
];
fn from_code(enhanced: &str, basic: &str) -> Meaning {
    let detail = enhanced.split_once('.').map(|(_, d)| d).unwrap_or("");
    let (summary, advice) = match detail {
        "1.1" => ("The recipient’s address doesn’t exist", "Check the spelling. Remove the address from your lists."),
        "1.2" => ("The recipient’s domain doesn’t exist or can’t receive mail", "Check the domain’s spelling and its MX records."),
        "1.3" | "1.6" => ("The recipient’s address is invalid or has moved", "Ask the recipient for their current address."),
        "1.7" | "1.8" => ("The sender’s address or domain is invalid", "Use a real From domain that has DNS records."),
        "1.10" => ("The recipient’s domain says it never accepts mail (null MX)", "Use a different address."),
        "2.0" | "2.1" => ("The recipient’s mailbox is turned off or not accepting mail", "Reach the recipient another way."),
        "2.2" => ("The recipient’s mailbox is full", "Try later, or reach the recipient another way."),
        "2.3" | "3.4" => ("The message is too large for the receiver", "Send a link instead of an attachment."),
        "3.1" | "3.2" => ("The receiving server is full or not accepting mail right now", "Wait. A normal mail server retries on its own."),
        "4.1" | "4.2" => ("The receiving server didn’t answer, or the connection dropped", "Test the receiving server’s port 25 from the sending network."),
        "4.3" | "4.4" => ("The sender couldn’t find where to deliver the mail", "Check the recipient domain’s MX records."),
        "4.6" => ("The mail is going in circles between servers", "Check forwarding rules and MX records for a loop."),
        "4.7" => ("Delivery took too long, so the sender gave up", "See the earlier errors for the real cause, then send again."),
        "5.2" => ("The receiver didn’t accept the SMTP command", "Check the sending server’s log for the full conversation."),
        "5.3" => ("The message has too many recipients", "Send to fewer people at a time."),
        "6.0" | "6.1" | "6.2" | "6.3" | "6.5" => ("The receiver can’t handle the message’s format", "Send it as standard MIME with ordinary encodings."),
        "7.0" => ("A security policy refused the message", "Read the receiver’s text for the exact rule."),
        "7.1" => ("The receiver’s policy refused the message", "Often reputation, blocklists or a recipient who only accepts some senders. Read the receiver’s text."),
        "7.8" | "7.9" | "7.14" => ("Signing in to the mail server failed", "Check the user name, the password and whether an app password is needed."),
        "7.20" | "7.21" | "7.22" => ("No DKIM signature passed", "Sign the message for the From domain."),
        "7.23" | "7.24" => ("SPF validation failed", "Add the sending server to the domain’s SPF record."),
        "7.25" => ("The sending server has no valid reverse DNS", "Ask the owner of the sending IP to publish a PTR record."),
        "7.26" => ("The receiver rejected it because authentication failed", "Make SPF or DKIM pass for the From domain. Large providers expect both."),
        "7.27" => ("The sender’s domain says it never receives mail (null MX)", "Send from a domain that can receive replies."),
        "7.28" => ("The sender sent too much, too fast", "Slow down, then raise volume gradually."),
        "7.29" => ("ARC validation failed", "Check the forwarder that last sealed the message."),
        "7.509" => ("The receiver rejected it because DMARC failed", "Make SPF or DKIM pass for the same domain as the From address."),
        _ => match basic {
            "421" => ("The server is busy or closed the connection", "Wait. A normal mail server retries on its own."),
            "450" | "451" => ("A temporary problem at the receiver", "Wait. A normal mail server retries on its own."),
            "452" => ("The receiver is short of space or limits recipients", "Wait, or send to fewer people at a time."),
            "530" => ("The server wants you to sign in or use encryption first", "Turn on STARTTLS and authentication."),
            "535" => ("Signing in to the mail server failed", "Check the user name, the password and whether an app password is needed."),
            "550" => ("The receiver refused the recipient or the message", "Read the receiver’s text for the reason."),
            "551" => ("The recipient isn’t handled by this server", "Check the recipient domain’s MX records."),
            "552" => ("The mailbox is full or the message is too large", "Send a smaller message, or try later."),
            "553" => ("The receiver refused an address as invalid", "Check the sender’s and recipient’s addresses."),
            "554" => ("The receiver refused the message", "Read the receiver’s text for the reason."),
            _ => ("The receiver’s text doesn’t match a known reason", "Read the original text for the reason."),
        },
    };
    Meaning { summary, advice }
}
/// Explains one SMTP error or diagnostic line.
pub fn explain(text: &str, status: &str, target: &str) -> Finding {
    let text = unfold(text);
    let enhanced = pattern!(r"\b([245]\.\d{1,3}\.\d{1,3})\b")
        .captures(&text)
        .map(|c| c[1].to_string())
        .or_else(|| {
            pattern!(r"([245]\.\d{1,3}\.\d{1,3})")
                .captures(status)
                .map(|c| c[1].to_string())
        })
        .unwrap_or_default();
    let basic = pattern!(r"(?:^|[^\d.])([245]\d\d)(?:[ -]|$)")
        .captures(&text)
        .map(|c| c[1].to_string())
        .unwrap_or_default();
    let phrase = PHRASES
        .iter()
        .find(|(p, _, _)| regex::Regex::new(p).is_ok_and(|p| p.is_match(&text)))
        .map(|(_, summary, advice)| Meaning { summary, advice });
    let known = phrase.is_some() || !enhanced.is_empty() || !basic.is_empty();
    let meaning = phrase.unwrap_or_else(|| from_code(&enhanced, &basic));
    let class = enhanced.chars().next().or(basic.chars().next());
    let (state, kind) = match class {
        Some('2') => (Status::Pass, "Delivered or accepted"),
        Some('4') => (Status::Warn, "Temporary: the sender should retry"),
        Some('5') => (Status::Fail, "Permanent: retrying won’t help"),
        _ => (if known { Status::Fail } else { Status::Info }, ""),
    };
    let summary = if state == Status::Pass {
        "The server accepted it"
    } else {
        meaning.summary
    };
    let finding = Finding::titled("bounce", "Bounce", target, state, summary)
        .fact("Kind", kind)
        .fact("Status code", &enhanced)
        .fact("SMTP code", &basic)
        .fact("Server’s words", &text);
    if state == Status::Pass {
        finding
    } else {
        finding.advice(meaning.advice)
    }
}

fn fields(text: &str) -> Vec<(String, String)> {
    raw_headers(format!("{}\r\n\r\n", text.trim()).as_bytes())
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), unfold(&v)))
        .collect()
}
fn get<'a>(fields: &'a [(String, String)], key: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| {
            v.split_once(';')
                .filter(|(t, _)| {
                    matches!(
                        t.trim().to_ascii_lowercase().as_str(),
                        "rfc822" | "smtp" | "dns" | "x-postfix" | "x-unix" | "utf-8"
                    )
                })
                .map(|(_, v)| v.trim())
                .unwrap_or(v)
        })
        .unwrap_or("")
}
/// A finding when the message is a bounce or an abuse complaint, otherwise nothing.
pub fn explain_message(raw: &[u8], mail: &ParsedMail<'_>) -> Option<Finding> {
    for part in parts(mail) {
        let kind = part.ctype.mimetype.to_ascii_lowercase();
        if kind == "message/feedback-report" {
            let f = fields(&part.get_body().ok()?);
            return Some(
                Finding::titled("bounce", "Complaint", get(&f, "original-rcpt-to"), Status::Fail, format!("A recipient reported this mail as {}", get(&f, "feedback-type")))
                    .fact("Reported by", get(&f, "user-agent"))
                    .fact("Sending IP", get(&f, "source-ip"))
                    .fact("Envelope from", get(&f, "original-mail-from"))
                    .fact("Arrived", get(&f, "arrival-date"))
                    .fact("Domain", get(&f, "reported-domain"))
                    .advice("Remove this recipient from your lists. Many complaints will hurt your reputation."),
            );
        }
        if kind != "message/delivery-status" && kind != "message/global-delivery-status" {
            continue;
        }
        let body = part.get_body().ok()?.replace("\r\n", "\n");
        let groups: Vec<_> = body
            .split("\n\n")
            .map(fields)
            .filter(|f| !f.is_empty())
            .collect();
        let recipients: Vec<_> = groups
            .iter()
            .filter(|g| !get(g, "final-recipient").is_empty() || !get(g, "action").is_empty())
            .collect();
        let first = recipients.first()?;
        let diagnostic = [get(first, "diagnostic-code"), get(first, "status")]
            .into_iter()
            .find(|t| !t.is_empty())
            .unwrap_or("");
        let mut out = explain(
            diagnostic,
            get(first, "status"),
            get(first, "final-recipient"),
        )
        .fact("Reported by", get(&groups[0], "reporting-mta"))
        .fact("Refused by", get(first, "remote-mta"));
        match get(first, "action") {
            "delayed" => {
                out.status = Status::Warn;
                out.summary = format!("Delayed, not failed yet. {}", out.summary);
            }
            "delivered" | "relayed" | "expanded" => {
                out.status = Status::Pass;
                out.summary = "Delivered".into();
                out.next_steps.clear();
            }
            _ => {}
        }
        if recipients.len() > 1 {
            for r in &recipients {
                out = out.row(
                    get(r, "status"),
                    get(r, "final-recipient"),
                    get(r, "diagnostic-code"),
                );
            }
        }
        return Some(out);
    }
    // Some servers send a plain-text bounce instead of a structured one.
    let from = addresses(mail, "From")
        .first()
        .map(|(_, a)| a.to_lowercase())
        .unwrap_or_default();
    if !from.starts_with("mailer-daemon@") && !from.starts_with("postmaster@") {
        return None;
    }
    let text = parts(mail)
        .iter()
        .filter(|p| p.ctype.mimetype == "text/plain")
        .find_map(|p| p.get_body().ok())
        .unwrap_or_else(|| String::from_utf8_lossy(split_message(raw).1).into_owned());
    let line = pattern!(r"(?m)^.*\b[45]\d\d[ -].*$").find(&text)?;
    Some(explain(line.as_str(), "", "message"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explains_common_errors() {
        let e = |t: &str| {
            let f = explain(t, "", "x");
            (f.status, f.summary)
        };
        assert_eq!(
            e("550 5.1.1 user unknown"),
            (Status::Fail, "The recipient’s address doesn’t exist".into())
        );
        assert_eq!(
            e("550-5.7.26 This mail is unauthenticated").1,
            "The receiver rejected it because the sender isn’t authenticated"
        );
        assert_eq!(e("451 4.7.1 Greylisted, try again later").0, Status::Warn);
        assert_eq!(e("5.2.2").1, "The recipient’s mailbox is full");
        assert_eq!(e("250 2.0.0 OK").0, Status::Pass);
        assert_eq!(e("hello").0, Status::Info);
        assert_eq!(
            e("554 5.7.1 blocked using zen.spamhaus.org").1,
            "The sending server is on a blocklist or has a poor reputation"
        );
    }
    #[test]
    fn every_phrase_compiles() {
        for (p, _, _) in PHRASES {
            regex::Regex::new(p).unwrap();
        }
    }
    #[test]
    fn reads_structured_bounces() {
        let raw = b"From: mailer-daemon@a.example\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSorry\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.a.example\r\n\r\nFinal-Recipient: rfc822; bob@b.example\r\nAction: failed\r\nStatus: 5.2.2\r\nRemote-MTA: dns; mx.b.example\r\nDiagnostic-Code: smtp; 552 5.2.2 Over\r\n quota\r\n--b--\r\n";
        let f = explain_message(raw, &mailparse::parse_mail(raw).unwrap()).unwrap();
        assert_eq!(
            (f.status, f.target.as_str()),
            (Status::Fail, "bob@b.example")
        );
        assert_eq!(f.summary, "The recipient’s mailbox is full");
        assert!(f.evidence["facts"].to_string().contains("mx.b.example"));
        let plain = b"From: a@b.example\r\n\r\n550 no";
        assert!(explain_message(plain, &mailparse::parse_mail(plain).unwrap()).is_none());
    }
}
