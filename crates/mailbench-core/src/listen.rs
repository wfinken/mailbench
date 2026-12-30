//! A small receiving server for tests. It keeps or refuses mail on request and never relays it.
use crate::{
    explain,
    smtp::{Event, Stream},
    text::*,
    Finding, Status,
};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::{mpsc, Semaphore},
};

const MAX_SIZE: usize = 25 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// Takes every message.
    Accept,
    /// Refuses each sender and recipient pair once, then accepts it.
    Greylist,
    /// Refuses every recipient with a permanent error.
    Reject,
    /// Refuses every recipient with a temporary error.
    Tempfail,
    /// Says the mailbox is full.
    Full,
    /// Takes the content, then refuses it as spam.
    RejectContent,
    /// Closes the connection in the middle of the message.
    Drop,
    /// Turns every connection away as too busy.
    Busy,
}
#[derive(Clone)]
pub struct Options {
    pub bind: SocketAddr,
    pub behavior: Behavior,
    /// Pause before every reply.
    pub delay: Duration,
    /// Stop after this many messages, or refused attempts.
    pub count: Option<usize>,
    pub duration: Option<Duration>,
    pub output: Option<PathBuf>,
    /// Offer AUTH and accept any password. Passwords are never recorded.
    pub auth: bool,
    pub identity: Option<native_tls::Identity>,
}
/// A certificate and PKCS #8 key in PEM form, for STARTTLS.
pub fn identity(cert: &[u8], key: &[u8]) -> Result<native_tls::Identity> {
    native_tls::Identity::from_pkcs8(cert, key)
        .context("Couldn’t use this certificate and key. The key must be in PKCS #8 format")
}
struct Received {
    peer: SocketAddr,
    from: String,
    to: Vec<String>,
    message: Option<Vec<u8>>,
    result: String,
    encrypted: bool,
    bare_newlines: bool,
    events: Vec<Event>,
}
type Attempts = Arc<Mutex<HashMap<(String, String), Vec<Instant>>>>;

struct Client {
    stream: Option<Stream>,
    start: Instant,
    events: Vec<Event>,
    delay: Duration,
}
impl Client {
    fn event(&mut self, direction: &str, text: impl Into<String>) {
        if self.events.len() < 2000 {
            self.events.push(Event {
                elapsed_ms: self.start.elapsed().as_millis() as u64,
                direction: direction.into(),
                text: text.into(),
            });
        }
    }
    async fn say(&mut self, text: &str) -> Result<()> {
        tokio::time::sleep(self.delay).await;
        for line in text.lines() {
            self.event("server", line);
        }
        let stream = self.stream.as_mut().context("closed")?;
        stream
            .write_all((text.replace('\n', "\r\n") + "\r\n").as_bytes())
            .await?;
        stream.flush().await?;
        Ok(())
    }
    /// One line including its ending, or an error when the client leaves or stalls.
    async fn line(&mut self, wait: Duration, limit: usize) -> Result<Vec<u8>> {
        let stream = self.stream.as_mut().context("closed")?;
        tokio::time::timeout(wait, async {
            let mut out = vec![];
            loop {
                let buffer = stream.fill_buf().await?;
                if buffer.is_empty() {
                    bail!("The client closed the connection");
                }
                let end = buffer.iter().position(|b| *b == b'\n').map(|i| i + 1);
                let take = end.unwrap_or(buffer.len());
                if out.len() + take > limit {
                    bail!("Line too long");
                }
                out.extend_from_slice(&buffer[..take]);
                stream.consume(take);
                if end.is_some() {
                    return Ok(out);
                }
            }
        })
        .await
        .context("The client stopped responding")?
    }
}
/// The address inside MAIL FROM:<...> or RCPT TO:<...>.
fn path(line: &str) -> Option<String> {
    let rest = line.split_once(':')?.1.trim();
    if let Some(inner) = rest.strip_prefix('<') {
        return inner.split_once('>').map(|(a, _)| a.to_string());
    }
    rest.split_whitespace().next().map(str::to_string)
}
async fn serve(
    socket: tokio::net::TcpStream,
    peer: SocketAddr,
    o: Options,
    attempts: Attempts,
    results: mpsc::Sender<Received>,
) -> Result<()> {
    let mut c = Client {
        stream: Some(BufReader::new(Box::new(socket))),
        start: Instant::now(),
        events: vec![],
        delay: o.delay,
    };
    c.event("connect", format!("from {peer}"));
    let name = "mailbench.local";
    let (mut from, mut to): (Option<String>, Vec<String>) = (None, vec![]);
    let (mut encrypted, mut signed_in) = (false, false);
    let mut wait = Duration::from_secs(60);
    if o.behavior == Behavior::Busy {
        c.say(&format!("421 4.3.2 {name} Too busy, try again later"))
            .await?;
        let _ = results
            .send(Received {
                peer,
                from: String::new(),
                to,
                message: None,
                result: "turned away as too busy (421)".into(),
                encrypted,
                bare_newlines: false,
                events: c.events,
            })
            .await;
        return Ok(());
    }
    c.say(&format!("220 {name} ESMTP Mailbench test server"))
        .await?;
    let mut refused: Option<String> = None;
    // The session is reported once it ends, so the transcript includes the goodbye.
    let mut done: Vec<Received> = vec![];
    let mut last_from = String::new();
    let mut tried = vec![];
    loop {
        let Ok(raw) = c.line(wait, 8192).await else {
            break;
        };
        let line = String::from_utf8_lossy(&raw).trim_end().to_string();
        let mut words = line.split_whitespace();
        let verb = words.next().unwrap_or("").to_ascii_uppercase();
        let argument = words.next().unwrap_or("").to_string();
        c.event(
            "client",
            if verb == "AUTH" {
                "[AUTH REDACTED]"
            } else {
                &line
            },
        );
        let outcome = match verb.as_str() {
            "EHLO" => {
                (from, to) = (None, vec![]);
                let mut lines = vec![
                    name.to_string(),
                    "PIPELINING".into(),
                    format!("SIZE {MAX_SIZE}"),
                    "8BITMIME".into(),
                    "SMTPUTF8".into(),
                    "ENHANCEDSTATUSCODES".into(),
                ];
                if o.identity.is_some() && !encrypted {
                    lines.push("STARTTLS".into());
                }
                if o.auth && (encrypted || peer.ip().is_loopback()) {
                    lines.push("AUTH PLAIN LOGIN".into());
                }
                let last = lines.len() - 1;
                let text: Vec<_> = lines
                    .iter()
                    .enumerate()
                    .map(|(i, l)| format!("250{}{l}", if i == last { ' ' } else { '-' }))
                    .collect();
                c.say(&text.join("\n")).await
            }
            "HELO" => {
                (from, to) = (None, vec![]);
                c.say(&format!("250 {name}")).await
            }
            "STARTTLS" if o.identity.is_some() && !encrypted => {
                c.say("220 2.0.0 Ready to start TLS").await?;
                let stream = c.stream.take().context("closed")?;
                if !stream.buffer().is_empty() {
                    bail!("Commands sent before TLS started");
                }
                let acceptor =
                    native_tls::TlsAcceptor::new(o.identity.clone().context("no identity")?)?;
                let tls = tokio::time::timeout(
                    Duration::from_secs(20),
                    tokio_native_tls::TlsAcceptor::from(acceptor).accept(stream.into_inner()),
                )
                .await??;
                c.stream = Some(BufReader::new(Box::new(tls)));
                c.event("tls", "TLS established");
                encrypted = true;
                (from, to) = (None, vec![]);
                Ok(())
            }
            "AUTH" if o.auth && (encrypted || peer.ip().is_loopback()) => {
                let steps = match (argument.to_ascii_uppercase().as_str(), words.next()) {
                    ("PLAIN", Some(_)) => 0,
                    ("PLAIN", None) => 1,
                    ("LOGIN", Some(_)) => 1,
                    ("LOGIN", None) => 2,
                    _ => 9,
                };
                if steps == 9 {
                    c.say("504 5.5.4 Use PLAIN or LOGIN").await
                } else {
                    for step in 0..steps {
                        c.say(if argument.eq_ignore_ascii_case("PLAIN") {
                            "334 "
                        } else if step + 1 == steps {
                            "334 UGFzc3dvcmQ6"
                        } else {
                            "334 VXNlcm5hbWU6"
                        })
                        .await?;
                        c.line(wait, 8192).await?;
                        c.event("client", "[AUTH REDACTED]");
                    }
                    signed_in = true;
                    c.say("235 2.7.0 Accepted (any password works here)").await
                }
            }
            "MAIL" => match path(&line) {
                Some(address) => {
                    last_from = address.clone();
                    from = Some(address);
                    to.clear();
                    c.say("250 2.1.0 OK").await
                }
                None => c.say("501 5.5.4 Expected MAIL FROM:<address>").await,
            },
            "RCPT" if from.is_none() => c.say("503 5.5.1 Send MAIL FROM first").await,
            "RCPT" => match path(&line) {
                Some(address) if !address.is_empty() => {
                    let sender = from.clone().unwrap_or_default();
                    let first = {
                        let mut all = attempts.lock().expect("not poisoned");
                        if all.len() > 10_000 {
                            all.clear();
                        }
                        let list = all.entry((sender, address.clone())).or_default();
                        list.push(Instant::now());
                        list.len() == 1
                    };
                    let no = match o.behavior {
                        Behavior::Greylist if first => {
                            Some("451 4.7.1 Greylisted, try again later")
                        }
                        Behavior::Reject => Some("550 5.1.1 User unknown"),
                        Behavior::Tempfail => Some("451 4.3.0 Temporary problem, try again later"),
                        Behavior::Full => Some("452 4.2.2 Mailbox full"),
                        _ => None,
                    };
                    match no {
                        Some(text) => {
                            refused = Some(text.into());
                            tried.push(address);
                            c.say(text).await
                        }
                        None if to.len() >= 1000 => c.say("452 4.5.3 Too many recipients").await,
                        None => {
                            to.push(address);
                            c.say("250 2.1.5 OK").await
                        }
                    }
                }
                _ => c.say("501 5.5.4 Expected RCPT TO:<address>").await,
            },
            "DATA" if to.is_empty() => c.say("503 5.5.1 No valid recipients").await,
            "DATA" => {
                c.say("354 End with a dot on its own line").await?;
                let mut message: Vec<u8> = vec![];
                let (mut bare, mut full_line, mut too_big, mut count) =
                    (false, true, false, 0usize);
                loop {
                    let line = c.line(Duration::from_secs(60), MAX_SIZE).await?;
                    // Only CRLF.CRLF ends a message. Anything looser invites SMTP smuggling.
                    if full_line && line == b".\r\n" {
                        break;
                    }
                    full_line = line.ends_with(b"\r\n");
                    bare |= !full_line;
                    count += 1;
                    if o.behavior == Behavior::Drop && count > 2 {
                        c.event("server", "(connection dropped on purpose)");
                        let _ = results
                            .send(Received {
                                peer,
                                from: from.unwrap_or_default(),
                                to,
                                message: None,
                                result: "dropped in the middle of the message".into(),
                                encrypted,
                                bare_newlines: bare,
                                events: c.events,
                            })
                            .await;
                        return Ok(());
                    }
                    let line = if line.starts_with(b".") {
                        &line[1..]
                    } else {
                        &line[..]
                    };
                    if message.len() + line.len() > MAX_SIZE {
                        too_big = true;
                    } else if !too_big {
                        message.extend_from_slice(line);
                    }
                }
                c.event("client", format!("[message, {} bytes]", message.len()));
                let (reply, keep) = if too_big {
                    ("552 5.3.4 Message too large", false)
                } else if o.behavior == Behavior::RejectContent {
                    ("554 5.7.1 Message refused as spam", false)
                } else {
                    ("250 2.0.0 Accepted for testing, not delivered", true)
                };
                c.say(reply).await?;
                done.push(Received {
                    peer,
                    from: from.take().unwrap_or_default(),
                    to: std::mem::take(&mut to),
                    message: keep.then_some(message),
                    result: if keep {
                        "accepted".into()
                    } else {
                        format!("refused: {reply}")
                    },
                    encrypted,
                    bare_newlines: bare,
                    events: vec![],
                });
                refused = None;
                wait = Duration::from_secs(5);
                Ok(())
            }
            "RSET" => {
                (from, to) = (None, vec![]);
                c.say("250 2.0.0 OK").await
            }
            "NOOP" => c.say("250 2.0.0 OK").await,
            "VRFY" => c.say("252 2.5.0 Not verified").await,
            "QUIT" => {
                let _ = c.say("221 2.0.0 Bye").await;
                break;
            }
            _ => c.say("500 5.5.1 Unknown command").await,
        };
        if outcome.is_err() {
            break;
        }
    }
    if signed_in {
        c.event("tls", "Client signed in; the password wasn’t recorded");
    }
    if let Some(reply) = refused {
        done.push(Received {
            peer,
            from: last_from,
            to: tried,
            message: None,
            result: format!("refused: {reply}"),
            encrypted,
            bare_newlines: false,
            events: vec![],
        });
    }
    for mut item in done {
        item.events = c.events.clone();
        let _ = results.send(item).await;
    }
    Ok(())
}
pub async fn run(
    o: Options,
    announce: bool,
    stop: impl Future<Output = ()>,
) -> Result<Vec<Finding>> {
    let listener = TcpListener::bind(o.bind).await.with_context(|| {
        format!(
            "Couldn’t listen on {}. Another program may be using that port",
            o.bind
        )
    })?;
    let address = listener.local_addr()?;
    if let Some(folder) = &o.output {
        tokio::fs::create_dir_all(folder).await?;
    }
    if announce {
        eprintln!(
            "Listening on {address}. Mail is kept here and never delivered. Press Ctrl-C to stop."
        );
    }
    let attempts = Attempts::default();
    let (sender, mut results) = mpsc::channel(100);
    let slots = Arc::new(Semaphore::new(50));
    let end = async {
        match o.duration {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(stop, end);
    let mut findings = vec![];
    let mut only: Option<Vec<u8>> = None;
    let mut received = 0;
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = &mut end => break,
            connection = listener.accept() => {
                let Ok((socket, peer)) = connection else { continue };
                let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                let (o, attempts, sender) = (o.clone(), attempts.clone(), sender.clone());
                tokio::spawn(async move { let _slot = slot; let _ = serve(socket, peer, o, attempts, sender).await; });
            }
            Some(item) = results.recv() => {
                let kept = item.message.is_some();
                let mut finding = report(&item);
                if let Some(message) = &item.message {
                    received += 1;
                    if let Some(folder) = &o.output {
                        let file = folder.join(format!("{}-{}.eml", chrono::Local::now().format("%Y%m%d-%H%M%S"), &uuid::Uuid::new_v4().simple().to_string()[..6]));
                        finding = match tokio::fs::write(&file, message).await { Ok(()) => finding.fact("Saved as", file.display()), Err(e) => finding.advice(&format!("Couldn’t save the message: {e}")) };
                    }
                    only = Some(message.clone());
                }
                if announce { eprintln!("{}", finding.summary); }
                if findings.len() < 1000 { findings.push(finding); }
                // A greylisted attempt isn't the end; the point is to see the retry.
                let done = if o.behavior == Behavior::Greylist { received } else { findings.len() };
                if (kept || o.behavior != Behavior::Greylist) && o.count.is_some_and(|n| done >= n) { break; }
            }
        }
    }
    if findings.is_empty() {
        return Ok(vec![Finding::titled("listen", "Test Server", &address.to_string(), Status::Warn, "No mail arrived")
            .advice("Point the sending app at this address and port, with encryption off unless you gave a certificate.")]);
    }
    let retries: Vec<_> = attempts
        .lock()
        .expect("not poisoned")
        .iter()
        .filter(|(_, t)| t.len() > 1)
        .map(|((f, t), times)| {
            let gaps: Vec<_> = times
                .windows(2)
                .map(|w| duration((w[1] - w[0]).as_secs() as i64))
                .collect();
            (
                times.len(),
                format!("{} → {t}", if f.is_empty() { "<>" } else { f }),
                format!("waited {}", gaps.join(", ")),
            )
        })
        .collect();
    if !retries.is_empty() {
        let mut finding = Finding::titled(
            "listen.retries",
            "Repeat Attempts",
            &address.to_string(),
            Status::Info,
            format!(
                "{} tried more than once",
                count(
                    retries.len(),
                    "sender and recipient pair",
                    "sender and recipient pairs"
                )
            ),
        );
        for (n, pair, gaps) in retries {
            finding = finding.row(format!("{n}×"), pair, gaps);
        }
        findings.push(finding);
    }
    if received == 1 {
        if let Some(message) = only {
            findings.extend(explain::analyze(&message, false, Duration::from_secs(5)).await);
        }
    }
    Ok(findings)
}
fn report(item: &Received) -> Finding {
    let subject = item
        .message
        .as_ref()
        .and_then(|m| {
            mailparse::parse_headers(m).ok().and_then(|(h, _)| {
                use mailparse::MailHeaderMap;
                h.get_first_value("Subject")
            })
        })
        .unwrap_or_default();
    let recipients = if item.to.is_empty() {
        String::new()
    } else {
        format!(" for {}", item.to.join(", "))
    };
    let summary = match &item.message {
        Some(_) => format!(
            "Received “{}”{recipients}",
            if subject.is_empty() {
                "(no subject)"
            } else {
                &subject
            }
        ),
        None => format!("Attempt{recipients} {}", item.result),
    };
    let mut out = Finding::titled(
        "listen",
        "Test Server",
        &item.peer.to_string(),
        if item.bare_newlines {
            Status::Warn
        } else if item.message.is_some() {
            Status::Pass
        } else {
            Status::Info
        },
        summary,
    )
    .fact(
        "Envelope from",
        if item.from.is_empty() {
            "<>"
        } else {
            &item.from
        },
    )
    .fact("Envelope to", item.to.join("\n"))
    .fact("Subject", subject)
    .fact("Encrypted", if item.encrypted { "yes" } else { "no" })
    .fact("Result", &item.result)
    .with("transcript", json!(item.events));
    if let Some(message) = &item.message {
        out = out.fact("Size", format!("{} bytes", message.len()));
        out = out.with(
            "message",
            String::from_utf8_lossy(&message[..message.len().min(1 << 20)]).into(),
        );
    }
    if item.bare_newlines {
        out = out
            .advice("The sender ended lines with LF instead of CRLF. Strict servers refuse that.");
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp::{self, SmtpOptions, Submission, TlsMode};
    async fn send(port: u16) -> Finding {
        let to = ["b@example.net".to_string()];
        smtp::run(
            &SmtpOptions {
                host: "127.0.0.1".into(),
                port,
                tls: TlsMode::Off,
                ..Default::default()
            },
            Some(Submission {
                sender: "a@example.com",
                recipients: &to,
                message: b"Subject: Hi\r\n\r\n.dot\r\n",
                username: None,
                password: None,
            }),
        )
        .await
    }
    async fn exchange(behavior: Behavior, sends: usize) -> (Vec<Finding>, Vec<Finding>) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let o = Options {
            bind: ([127, 0, 0, 1], port).into(),
            behavior,
            delay: Duration::ZERO,
            count: Some(1),
            duration: Some(Duration::from_secs(10)),
            output: None,
            auth: true,
            identity: None,
        };
        let server = tokio::spawn(run(o, false, std::future::pending()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut sent = vec![];
        for _ in 0..sends {
            sent.push(send(port).await);
        }
        (server.await.unwrap().unwrap(), sent)
    }
    #[tokio::test]
    async fn receives_exactly_what_was_sent() {
        let (got, sent) = exchange(Behavior::Accept, 1).await;
        assert_ne!(sent[0].status, Status::Error);
        assert_eq!(got[0].evidence["message"], "Subject: Hi\r\n\r\n.dot\r\n");
        assert_eq!(got[0].summary, "Received “Hi” for b@example.net");
        assert!(got.iter().any(|f| f.test == "message.safety"));
        assert!(got[0].evidence["transcript"].to_string().contains("QUIT"));
    }
    #[tokio::test]
    async fn misbehaves_on_request() {
        let (got, sent) = exchange(Behavior::Greylist, 2).await;
        assert_eq!(sent[0].status, Status::Fail);
        assert!(
            got.iter().any(|f| f.test == "listen.retries")
                && got.iter().any(|f| f.summary.starts_with("Received"))
        );
        for behavior in [
            Behavior::Reject,
            Behavior::Tempfail,
            Behavior::Full,
            Behavior::RejectContent,
            Behavior::Drop,
            Behavior::Busy,
        ] {
            let (got, sent) = exchange(behavior, 1).await;
            assert!(
                matches!(sent[0].status, Status::Fail | Status::Error),
                "{behavior:?}"
            );
            assert!(
                got[0].summary.starts_with("Attempt"),
                "{behavior:?}: {}",
                got[0].summary
            );
        }
    }
    #[test]
    fn reads_paths() {
        assert_eq!(path("MAIL FROM:<> SIZE=1").as_deref(), Some(""));
        assert_eq!(path("RCPT TO: <a@b.c>").as_deref(), Some("a@b.c"));
        assert_eq!(path("MAIL"), None);
    }
}
