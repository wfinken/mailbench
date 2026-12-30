use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use mailbench_core::{
    auth, bounce, compare,
    dns::Dns,
    domain, explain, formats, listen, message, probe, reports, reputation, scrub,
    smtp::{self, SmtpOptions, TlsMode},
    storage, swaks, text, *,
};
use serde_json::json;
use std::{net::IpAddr, path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(
    name = "mailbench",
    version,
    about = "Local-first email infrastructure diagnostics"
)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[arg(short = 'q', long, global = true)]
    quiet: bool,
    #[arg(short='v',long,global=true,action=clap::ArgAction::Count)]
    verbose: u8,
    #[arg(long, global = true)]
    no_color: bool,
    #[arg(long,global=true,default_value_t=10,value_parser=clap::value_parser!(u64).range(1..=300))]
    timeout: u64,
    #[arg(
        long,
        global = true,
        help = "Save this result locally; may contain infrastructure and message metadata"
    )]
    save: bool,
    #[command(subcommand)]
    command: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Check(Check),
    Dns {
        kind: String,
        target: String,
        record_type: Option<String>,
        #[arg(long)]
        resolver: Option<IpAddr>,
        #[arg(long)]
        tcp: bool,
    },
    Mx {
        domain: String,
        #[arg(
            long,
            help = "Also connect to every mail server over IPv4 and IPv6; sends nothing"
        )]
        probe: bool,
        #[arg(long, default_value = "mailbench.local")]
        ehlo: String,
    },
    /// MTA-STS, TLS reporting, DANE, BIMI and mail app setup for a domain
    Policies {
        domain: String,
    },
    /// Blocklists, network owner and domain age. Tells outside services what you're checking
    Reputation {
        target: String,
        #[arg(
            long,
            help = "DNS server for blocklist lookups; many lists refuse public resolvers"
        )]
        resolver: Option<IpAddr>,
    },
    /// Writes SPF, DMARC, TLS-RPT and MTA-STS records to paste into DNS. Changes nothing
    Records(Records),
    /// Explains a bounce message or an SMTP error
    Bounce {
        #[arg(required_unless_present = "text", conflicts_with = "text")]
        file: Option<PathBuf>,
        #[arg(long, help = "An error such as \"550 5.7.26 ...\"")]
        text: Option<String>,
    },
    /// Reads DMARC and TLS reports: XML, JSON, gzip, zip, or the email they came in
    Aggregate {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Runs a local receiving server for tests. Nothing is relayed
    Listen(Listen),
    /// Security checks for a mail server you run or are allowed to test
    Probe(ServerProbe),
    Ptr {
        ip: IpAddr,
    },
    Spf {
        #[command(subcommand)]
        command: Spf,
    },
    Dkim {
        #[command(subcommand)]
        command: Dkim,
    },
    Dmarc {
        #[command(subcommand)]
        command: Dmarc,
    },
    Smtp {
        #[command(subcommand)]
        command: Smtp,
    },
    Tls(Probe),
    Send(Send),
    Swaks(Send),
    Message {
        #[command(subcommand)]
        command: Message,
    },
    Headers {
        file: PathBuf,
    },
    Auth(Evaluate),
    Profile {
        #[command(subcommand)]
        command: Profile,
    },
    History {
        #[command(subcommand)]
        command: History,
    },
    Report {
        id: String,
        #[arg(long,value_enum,default_value_t=ReportFormat::Markdown)]
        format: ReportFormat,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Config {
        #[command(subcommand)]
        command: Config,
    },
    Doctor,
}
#[derive(Args)]
struct Records {
    domain: String,
    #[arg(long, help = "An IP address or range that sends mail; repeatable")]
    ip: Vec<String>,
    #[arg(long, help = "A service's SPF domain; repeatable")]
    include: Vec<String>,
    #[arg(long, help = "The domain's own MX servers send mail")]
    mx: bool,
    #[arg(long, value_enum, default_value_t = Policy::None)]
    policy: Policy,
    #[arg(long, help = "Address that receives DMARC and TLS reports")]
    report_to: Option<String>,
    #[arg(long, help = "A mail server to put in an MTA-STS policy; repeatable")]
    mta_sts: Vec<String>,
}
#[derive(Clone, Copy, ValueEnum)]
enum Policy {
    None,
    Quarantine,
    Reject,
}
#[derive(Clone, Copy, ValueEnum)]
enum Behavior {
    Accept,
    Greylist,
    Reject,
    Tempfail,
    Full,
    RejectContent,
    Drop,
    Busy,
}
impl From<Behavior> for listen::Behavior {
    fn from(b: Behavior) -> Self {
        match b {
            Behavior::Accept => Self::Accept,
            Behavior::Greylist => Self::Greylist,
            Behavior::Reject => Self::Reject,
            Behavior::Tempfail => Self::Tempfail,
            Behavior::Full => Self::Full,
            Behavior::RejectContent => Self::RejectContent,
            Behavior::Drop => Self::Drop,
            Behavior::Busy => Self::Busy,
        }
    }
}
#[derive(Args)]
struct Listen {
    #[arg(
        long,
        default_value = "127.0.0.1:2525",
        help = "Address and port, or only a port"
    )]
    bind: String,
    #[arg(long, value_enum, default_value_t = Behavior::Accept)]
    behavior: Behavior,
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=600), help = "Seconds to wait before each reply")]
    delay: u64,
    #[arg(long, help = "Stop after this many messages or refused attempts")]
    count: Option<usize>,
    #[arg(long = "for", value_name = "SECONDS", help = "Stop after this long")]
    duration: Option<u64>,
    #[arg(
        long,
        value_name = "FOLDER",
        help = "Save each message as an .eml file"
    )]
    output: Option<PathBuf>,
    #[arg(
        long,
        help = "Offer sign-in and accept any password; passwords are never recorded"
    )]
    auth: bool,
    #[arg(long, requires = "key", help = "PEM certificate; turns on STARTTLS")]
    cert: Option<PathBuf>,
    #[arg(long, requires = "cert", help = "PEM private key in PKCS #8 format")]
    key: Option<PathBuf>,
    #[arg(long, help = "Allow an address that other computers can reach")]
    allow_remote: bool,
}
#[derive(Args)]
struct ServerProbe {
    #[command(flatten)]
    probe: Probe,
    #[arg(long, help = "Confirms that you run this server or may test it")]
    authorized: bool,
    #[arg(long, help = "A domain this server receives mail for")]
    domain: Option<String>,
    #[arg(
        long,
        help = "A test mailbox on this server, for the SMTP smuggling check"
    )]
    to: Option<String>,
    #[arg(
        long,
        default_value = "probe@example.net",
        help = "An outside address for the relay check; nothing is sent to it"
    )]
    relay_to: String,
}
#[derive(Args)]
struct Check {
    domain: Option<String>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    smtp: Option<String>,
    #[arg(long)]
    ip: Option<IpAddr>,
    #[arg(long)]
    selector: Option<String>,
}
#[derive(Subcommand)]
enum Spf {
    Check {
        domain: String,
    },
    Test {
        domain: String,
        #[arg(long)]
        ip: IpAddr,
        #[arg(long)]
        mail_from: Option<String>,
        #[arg(long, default_value = "mailbench.local")]
        ehlo: String,
    },
}
#[derive(Subcommand)]
enum Dkim {
    Check {
        domain: String,
        #[arg(long)]
        selector: String,
    },
    /// Tries common selector names
    Discover {
        domain: String,
    },
    Inspect {
        name: String,
    },
    Verify {
        file: PathBuf,
    },
}
#[derive(Subcommand)]
enum Dmarc {
    Check { domain: String },
    Evaluate(Evaluate),
}
#[derive(Args)]
struct Evaluate {
    file: PathBuf,
    #[arg(long)]
    ip: IpAddr,
    #[arg(long)]
    mail_from: String,
    #[arg(long)]
    ehlo: String,
}
#[derive(Subcommand)]
enum Smtp {
    Test(Probe),
}
#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Starttls,
    Implicit,
    Off,
}
impl From<Mode> for TlsMode {
    fn from(m: Mode) -> Self {
        match m {
            Mode::Starttls => Self::Starttls,
            Mode::Implicit => Self::Implicit,
            Mode::Off => Self::Off,
        }
    }
}
#[derive(Args)]
struct Probe {
    host: String,
    #[arg(long, value_enum)]
    tls_mode: Option<Mode>,
    #[arg(long, default_value = "mailbench.local")]
    ehlo: String,
    #[arg(long)]
    no_verify: bool,
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    source_ip: Option<IpAddr>,
    #[arg(long)]
    ca_file: Option<String>,
}
impl Probe {
    fn options(&self, timeout: u64) -> Result<SmtpOptions> {
        let (host, port) = smtp::endpoint(&self.host, 25)?;
        Ok(SmtpOptions {
            host,
            port,
            ehlo: self.ehlo.clone(),
            tls: self.tls_mode.map(Into::into).unwrap_or(if port == 465 {
                TlsMode::Implicit
            } else {
                TlsMode::Starttls
            }),
            no_verify: self.no_verify,
            sni: self.sni.clone(),
            source_ip: self.source_ip,
            ca_file: self.ca_file.clone(),
            timeout_secs: timeout,
        })
    }
}
#[derive(Args)]
struct Send {
    #[command(flatten)]
    probe: Probe,
    #[arg(long)]
    from: String,
    #[arg(long, required = true)]
    to: Vec<String>,
    #[arg(long, default_value = "[MAILBENCH] SMTP Test")]
    subject: String,
    #[arg(long, default_value = "Mailbench implementation test.")]
    body: String,
    #[arg(long)]
    html: bool,
    #[arg(long)]
    header: Vec<String>,
    #[arg(long)]
    username: Option<String>,
    #[arg(long, conflicts_with = "password_stdin")]
    password_env: Option<String>,
    #[arg(long)]
    password_stdin: bool,
    #[arg(long, help = "Build the message/command without sending")]
    dry_run: bool,
}
#[derive(Subcommand)]
enum Message {
    Inspect {
        file: PathBuf,
    },
    /// Route, DKIM, phishing signs, bulk mail rules and bounces, explained
    Analyze {
        file: PathBuf,
        #[arg(long, help = "Skip the DNS lookups that check signatures")]
        offline: bool,
    },
    /// What changed between two copies of a message
    Compare {
        before: PathBuf,
        after: PathBuf,
    },
    /// A copy without names, addresses, public IPs or content
    Scrub {
        file: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Turns an Outlook .msg file into .eml
    Convert {
        file: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Saves the messages in an .mbox, or the attachments in an .eml, .msg or winmail.dat
    Extract {
        file: PathBuf,
        #[arg(long, value_name = "FOLDER")]
        output: PathBuf,
    },
    Build {
        #[arg(long)]
        from: String,
        #[arg(long, required = true)]
        to: Vec<String>,
        #[arg(long, default_value = "[MAILBENCH] SMTP Test")]
        subject: String,
        #[arg(long, default_value = "Mailbench test")]
        body: String,
        #[arg(long)]
        html: bool,
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(Subcommand)]
enum Profile {
    List,
    Show { name: String },
    Import { file: PathBuf },
}
#[derive(Subcommand)]
enum History {
    List,
    Show {
        id: String,
    },
    Delete {
        id: String,
    },
    Clear {
        #[arg(long)]
        yes: bool,
    },
    Diff {
        before: String,
        after: String,
    },
}
#[derive(Subcommand)]
enum Config {
    Path,
    Validate,
}
#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Json,
    Markdown,
    Html,
}
/// A message as .eml bytes, converted from .msg or a one-message .mbox when needed.
async fn read_message(path: &PathBuf) -> Result<Vec<u8>> {
    formats::normalize(read_file(path).await?)
}
/// Writes a new file; an existing one is never replaced.
async fn write_new(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .with_context(|| format!("Couldn't create {}", path.display()))?;
    file.write_all(data).await?;
    file.flush().await?;
    Ok(())
}
async fn read_file(path: &PathBuf) -> Result<Vec<u8>> {
    let bytes = if path.as_os_str() == "-" {
        use tokio::io::AsyncReadExt;
        let mut b = vec![];
        tokio::io::stdin()
            .take(25 * 1024 * 1024 + 1)
            .read_to_end(&mut b)
            .await?;
        b
    } else {
        if tokio::fs::metadata(path).await?.len() > 25 * 1024 * 1024 {
            bail!("Message exceeds 25 MiB");
        }
        tokio::fs::read(path).await?
    };
    if bytes.len() > 25 * 1024 * 1024 {
        bail!("Message exceeds 25 MiB");
    }
    Ok(bytes)
}
fn info(test: &str, value: serde_json::Value) -> Finding {
    Finding::new(
        test,
        "local",
        Status::Info,
        "Local operation completed",
        value,
    )
}
fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
async fn execute(cli: &Cli) -> Result<Session> {
    let timeout = Duration::from_secs(cli.timeout);
    // Lazy DNS construction keeps profiles/history/message inspection usable offline.
    let dns = || Dns::new(None, false, timeout);
    let findings = match &cli.command {
        Cmd::Dns {
            kind,
            target,
            record_type,
            resolver,
            tcp,
        } => {
            let record = if kind.eq_ignore_ascii_case("query") {
                record_type
                    .as_deref()
                    .context("dns query requires a record type")?
            } else {
                if record_type.is_some() {
                    bail!("Unexpected third DNS argument");
                }
                kind.as_str()
            };
            vec![
                Dns::new(*resolver, *tcp, timeout)?
                    .query(
                        target,
                        record
                            .to_ascii_uppercase()
                            .parse()
                            .context("Unknown DNS record type")?,
                    )
                    .await,
            ]
        }
        Cmd::Mx {
            domain,
            probe: false,
            ..
        } => vec![dns()?.mx(domain).await],
        Cmd::Mx { domain, ehlo, .. } => {
            let base = SmtpOptions {
                ehlo: ehlo.clone(),
                timeout_secs: cli.timeout,
                ..Default::default()
            };
            probe::every_mx(&dns()?, domain, &base).await
        }
        Cmd::Policies { domain } => {
            let d = dns()?;
            let (a, b, c, e, f) = tokio::join!(
                domain::mta_sts(&d, domain, timeout),
                domain::tls_rpt(&d, domain),
                domain::dane(&d, domain),
                domain::bimi(&d, domain),
                domain::mail_apps(&d, domain)
            );
            vec![a, b, c, e, f]
        }
        Cmd::Reputation { target, resolver } => {
            reputation::check(&Dns::new(*resolver, false, timeout)?, target, timeout).await
        }
        Cmd::Records(r) => {
            let policy = match r.policy {
                Policy::None => "none",
                Policy::Quarantine => "quarantine",
                Policy::Reject => "reject",
            };
            let plan = domain::Plan {
                ips: r.ip.clone(),
                includes: r.include.clone(),
                mx: r.mx,
                policy: policy.into(),
                report_to: r.report_to.clone(),
                mta_sts_hosts: r.mta_sts.clone(),
            };
            domain::build(&r.domain, &plan)?
        }
        Cmd::Bounce { file, text } => {
            if let Some(text) = text {
                vec![bounce::explain(text, "", "error")]
            } else if let Some(file) = file {
                let raw = read_message(file).await?;
                let mail = text::parse(&raw)?;
                vec![bounce::explain_message(&raw, &mail)
                    .context("This message isn't a bounce or a complaint")?]
            } else {
                bail!("Give a file or --text")
            }
        }
        Cmd::Aggregate { files } => {
            let mut found = vec![];
            for file in files {
                found.extend(
                    reports::read(&read_file(file).await?)
                        .with_context(|| format!("{}", file.display()))?,
                );
            }
            found
        }
        Cmd::Listen(l) => {
            let bind = if l.bind.parse::<u16>().is_ok() {
                format!("127.0.0.1:{}", l.bind)
            } else {
                l.bind.clone()
            };
            let bind: std::net::SocketAddr = bind
                .parse()
                .context("Use an address and port such as 127.0.0.1:2525, or only a port")?;
            if !bind.ip().is_loopback() && !l.allow_remote {
                bail!("Other computers could reach {bind}. Add --allow-remote if you want that");
            }
            let identity = match (&l.cert, &l.key) {
                (Some(cert), Some(key)) => Some(listen::identity(
                    &tokio::fs::read(cert).await?,
                    &tokio::fs::read(key).await?,
                )?),
                _ => None,
            };
            let options = listen::Options {
                bind,
                behavior: l.behavior.into(),
                delay: Duration::from_secs(l.delay),
                count: l.count,
                duration: l.duration.map(Duration::from_secs),
                output: l.output.clone(),
                auth: l.auth,
                identity,
            };
            listen::run(options, !cli.quiet, stop_signal()).await?
        }
        Cmd::Probe(p) => {
            if !p.authorized {
                bail!("These checks can look like an attack. Add --authorized to confirm that you run this server or may test it");
            }
            let plan = probe::Plan {
                domain: p.domain.as_deref(),
                recipient: p.to.as_deref(),
                relay_to: &p.relay_to,
            };
            probe::run(&p.probe.options(cli.timeout)?, &plan).await?
        }
        Cmd::Ptr { ip } => vec![dns()?.ptr(*ip).await],
        Cmd::Spf { command } => match command {
            Spf::Check { domain } => {
                let d = dns()?;
                let (record, tree) =
                    tokio::join!(auth::spf_record(&d, domain), domain::spf_tree(&d, domain));
                vec![record, tree]
            }
            Spf::Test {
                domain,
                ip,
                mail_from,
                ehlo,
            } => {
                let sender = mail_from
                    .clone()
                    .unwrap_or_else(|| format!("postmaster@{domain}"));
                if sender.rsplit_once('@').map(|(_, d)| d) != Some(domain.as_str()) {
                    bail!("MAIL FROM domain must equal the domain being tested");
                }
                vec![auth::spf_test(domain, *ip, ehlo, &sender, timeout).await]
            }
        },
        Cmd::Dkim { command } => match command {
            Dkim::Check { domain, selector } => {
                vec![auth::dkim_key(&dns()?, domain, selector).await]
            }
            Dkim::Discover { domain } => domain::dkim_discover(&dns()?, domain).await,
            Dkim::Inspect { name } => {
                let (selector, domain) = name
                    .split_once("._domainkey.")
                    .context("Expected selector._domainkey.domain")?;
                vec![auth::dkim_key(&dns()?, domain, selector).await]
            }
            Dkim::Verify { file } => {
                auth::verify_message(&read_message(file).await?, None, timeout).await
            }
        },
        Cmd::Dmarc {
            command: Dmarc::Check { domain },
        } => vec![auth::dmarc_record(&dns()?, domain).await],
        Cmd::Dmarc {
            command: Dmarc::Evaluate(e),
        }
        | Cmd::Auth(e) => {
            auth::verify_message(
                &read_message(&e.file).await?,
                Some((e.ip, &e.ehlo, &e.mail_from)),
                timeout,
            )
            .await
        }
        Cmd::Smtp {
            command: Smtp::Test(p),
        }
        | Cmd::Tls(p) => vec![smtp::run(&p.options(cli.timeout)?, None).await],
        Cmd::Send(s) | Cmd::Swaks(s) => {
            let options = s.probe.options(cli.timeout)?;
            if matches!(&cli.command, Cmd::Swaks(_)) {
                if s.username.is_some()
                    || s.password_env.is_some()
                    || s.password_stdin
                    || s.html
                    || !s.header.is_empty()
                {
                    bail!("Swaks builder supports plain messages without authentication; use native send for those options");
                }
                let args = swaks::args(&options, &s.from, &s.to, &s.subject, &s.body)?;
                if s.dry_run {
                    vec![info(
                        "swaks.command",
                        json!({"command":swaks::command(&args)}),
                    )]
                } else {
                    vec![swaks::run(&args, timeout).await]
                }
            } else {
                let (id, raw) =
                    message::build(&s.from, &s.to, &s.subject, &s.body, s.html, &s.header)?;
                if s.dry_run {
                    vec![Finding::new(
                        "message.build",
                        "local",
                        Status::Info,
                        "Message built; nothing was sent",
                        json!({"trace_id":id,"message":String::from_utf8_lossy(&raw)}),
                    )]
                } else {
                    let password = if let Some(env) = &s.password_env {
                        Some(std::env::var(env).context("Password environment variable is unset")?)
                    } else if s.password_stdin {
                        use tokio::io::AsyncBufReadExt;
                        let mut line = String::new();
                        tokio::io::BufReader::new(tokio::io::stdin())
                            .read_line(&mut line)
                            .await?;
                        Some(line.trim_end_matches(['\r', '\n']).to_string())
                    } else {
                        None
                    };
                    if s.username.is_some() != password.is_some() {
                        bail!(
                            "Provide username and either password-env or password-stdin together"
                        );
                    }
                    let mut finding = smtp::run(
                        &options,
                        Some(smtp::Submission {
                            sender: &s.from,
                            recipients: &s.to,
                            message: &raw,
                            username: s.username.as_deref(),
                            password: password.as_deref(),
                        }),
                    )
                    .await;
                    finding.evidence["trace_id"] = json!(id);
                    vec![finding]
                }
            }
        }
        Cmd::Headers { file }
        | Cmd::Message {
            command: Message::Inspect { file },
        } => vec![message::inspect(&read_message(file).await?)],
        Cmd::Message {
            command: Message::Analyze { file, offline },
        } => explain::analyze(&read_message(file).await?, !offline, timeout).await,
        Cmd::Message {
            command: Message::Compare { before, after },
        } => compare::compare(&read_message(before).await?, &read_message(after).await?)?,
        Cmd::Message {
            command: Message::Scrub { file, output },
        } => {
            let (text, mut finding) = scrub::scrub(&read_message(file).await?);
            if let Some(path) = output {
                write_new(path, text.as_bytes()).await?;
                finding = finding.fact("Saved as", path.display());
            }
            vec![finding]
        }
        Cmd::Message {
            command: Message::Convert { file, output },
        } => {
            let raw = read_message(file).await?;
            write_new(output, &raw).await?;
            vec![Finding::titled(
                "message.convert",
                "Converted Message",
                "local",
                Status::Info,
                "Saved as .eml",
            )
            .fact("Saved as", output.display())
            .fact("Size", format!("{} bytes", raw.len()))]
        }
        Cmd::Message {
            command: Message::Extract { file, output },
        } => {
            let files = formats::safe_names(formats::extract(read_file(file).await?)?);
            tokio::fs::create_dir_all(output).await?;
            let mut finding = Finding::titled(
                "message.extract",
                "Extracted Files",
                "local",
                Status::Info,
                if files.is_empty() {
                    "This message has no attachments".into()
                } else {
                    format!("{} saved", text::count(files.len(), "file", "files"))
                },
            );
            for (name, data) in &files {
                write_new(&output.join(name), data).await?;
                finding = finding.row("file", name, format!("{} bytes", data.len()));
            }
            if !files.is_empty() {
                finding = finding
                    .advice("Files from email can be harmful. Scan them before you open them.");
            }
            vec![finding]
        }
        Cmd::Message {
            command:
                Message::Build {
                    from,
                    to,
                    subject,
                    body,
                    html,
                    output,
                },
        } => {
            let (id, raw) = message::build(from, to, subject, body, *html, &[])?;
            tokio::fs::write(output, &raw).await?;
            vec![info(
                "message.build",
                json!({"path":output,"trace_id":id,"size_bytes":raw.len()}),
            )]
        }
        Cmd::Check(c) => {
            let profile = c
                .profile
                .as_deref()
                .map(storage::load_profile)
                .transpose()?;
            let domain = c
                .domain
                .as_deref()
                .or(profile.as_ref().map(|p| p.domain.as_str()))
                .context("Provide a domain or --profile")?;
            let ip = c.ip.or(profile.as_ref().and_then(|p| p.sending_ip));
            let selector = c
                .selector
                .as_deref()
                .or(profile.as_ref().and_then(|p| p.selector.as_deref()));
            let d = dns()?;
            let (mx, spf, dmarc) = tokio::join!(
                d.mx(domain),
                auth::spf_record(&d, domain),
                auth::dmarc_record(&d, domain)
            );
            let mut fs = vec![mx, spf, dmarc];
            if let Some(selector) = selector {
                fs.push(auth::dkim_key(&d, domain, selector).await);
            } else {
                fs.push(Finding::new(
                    "dkim.dns",
                    domain,
                    Status::Skip,
                    "Not checked; a DKIM selector is required",
                    json!({}),
                ));
            }
            if let Some(ip) = ip {
                let sender = profile
                    .as_ref()
                    .and_then(|p| p.mail_from.clone())
                    .unwrap_or_else(|| format!("postmaster@{domain}"));
                let (ptr, spf) = tokio::join!(
                    d.ptr(ip),
                    auth::spf_test(domain, ip, "mailbench.local", &sender, timeout)
                );
                fs.extend([ptr, spf]);
            }
            if let Some(host) = &c.smtp {
                let (host, port) = smtp::endpoint(host, 25)?;
                fs.push(
                    smtp::run(
                        &SmtpOptions {
                            host,
                            port,
                            timeout_secs: cli.timeout,
                            tls: if port == 465 {
                                TlsMode::Implicit
                            } else {
                                TlsMode::Starttls
                            },
                            ..Default::default()
                        },
                        None,
                    )
                    .await,
                );
            } else if let Some(profile) = &profile {
                let mut options = profile.smtp.clone();
                options.timeout_secs = cli.timeout;
                fs.push(smtp::run(&options, None).await);
            }
            fs.push(Finding::new(
                "delivery",
                domain,
                Status::Skip,
                "Not tested; a domain check never sends email",
                json!({}),
            ));
            fs
        }
        Cmd::Profile { command } => match command {
            Profile::List => vec![info("profiles", json!({"profiles":storage::profiles()?}))],
            Profile::Show { name } => vec![info("profile", json!(storage::load_profile(name)?))],
            Profile::Import { file } => {
                let profile: storage::Profile = toml_profile(file)?;
                storage::save_profile(&profile)?;
                vec![info("profile.import", json!({"name":profile.name}))]
            }
        },
        Cmd::History { command } => match command {
            History::List => vec![info("history", json!({"sessions":storage::sessions()?}))],
            History::Show { id } => return storage::load_session(id),
            History::Delete { id } => {
                storage::delete_session(id)?;
                vec![info("history.delete", json!({"id":id}))]
            }
            History::Clear { yes } => {
                if !yes {
                    bail!("Clear history requires --yes");
                }
                let sessions = storage::sessions()?;
                for s in &sessions {
                    storage::delete_session(&s.id)?;
                }
                vec![info("history.clear", json!({"deleted":sessions.len()}))]
            }
            History::Diff { before, after } => {
                let a = storage::load_session(before)?;
                let b = storage::load_session(after)?;
                vec![info(
                    "history.diff",
                    json!({"before":a,"after":b,"changed":a.findings.iter().map(|f|json!({"test":f.test,"target":f.target,"before":f,"after":b.findings.iter().find(|g|g.test==f.test && g.target==f.target)})).collect::<Vec<_>>()}),
                )]
            }
        },
        Cmd::Report { id, format, output } => {
            let session = storage::load_session(id)?;
            let text=match format {ReportFormat::Json=>serde_json::to_string_pretty(&session)?,ReportFormat::Markdown=>session.markdown(),ReportFormat::Html=>format!("<!doctype html><meta charset=utf-8><title>Mailbench report</title><style>body{{font:15px system-ui;max-width:1000px;margin:40px auto}}pre{{white-space:pre-wrap}}</style><pre>{}</pre>",escape_html(&session.markdown()))};
            if let Some(path) = output {
                tokio::fs::write(path, text).await?;
                vec![info("report", json!({"path":path}))]
            } else {
                vec![info("report", json!({"content":text}))]
            }
        }
        Cmd::Config { command } => match command {
            Config::Path => vec![info("config", json!({"path":storage::root()?}))],
            Config::Validate => vec![info(
                "config",
                json!({"profiles":storage::profiles()?.len(),"valid":true}),
            )],
        },
        Cmd::Doctor => {
            let mut fs = vec![info(
                "doctor.platform",
                json!({"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"config":storage::root()?}),
            )];
            fs.push(match dns() {
                Ok(d) => Finding::new(
                    "doctor.dns",
                    "system",
                    Status::Info,
                    "System resolver configuration loaded; reachability not tested",
                    json!({"resolver":d.label}),
                ),
                Err(e) => Finding::error("doctor.dns", "system", e),
            });
            for (name, arg) in [("swaks", "--version"), ("openssl", "version")] {
                let mut command = tokio::process::Command::new(name);
                command.arg(arg).kill_on_drop(true);
                fs.push(
                    match tokio::time::timeout(timeout, command.output()).await {
                        Ok(Ok(out)) => Finding::new(
                            "doctor.dependency",
                            name,
                            if out.status.success() {
                                Status::Info
                            } else {
                                Status::Warn
                            },
                            String::from_utf8_lossy(&out.stdout)
                                .lines()
                                .next()
                                .unwrap_or_default(),
                            json!({"optional":true}),
                        ),
                        _ => Finding::new(
                            "doctor.dependency",
                            name,
                            Status::Warn,
                            "Optional tool not available",
                            json!({"optional":true}),
                        ),
                    },
                );
            }
            fs
        }
    };
    let target = findings
        .first()
        .map(|f| f.target.as_str())
        .unwrap_or("local");
    Ok(Session::new(target, findings.clone()))
}
fn toml_profile(path: &PathBuf) -> Result<storage::Profile> {
    storage::parse_profile(&std::fs::read_to_string(path)?)
}
#[tokio::main]
async fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 3 } else { 0 };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    let result = tokio::select! {
        result=execute(&cli)=>result,
        _=stop_signal(), if !matches!(&cli.command, Cmd::Listen(_))=>Ok(Session::new("canceled",vec![Finding::error("canceled","local","Operation canceled; an accepted message cannot be recalled")]))
    };
    let (session, mut exit) = match result {
        Ok(s) => {
            let code = s.exit_code();
            (s, code)
        }
        Err(e) => (
            Session::new(
                "configuration",
                vec![Finding::error("configuration", "local", format!("{e:#}"))],
            ),
            3,
        ),
    };
    if cli.save
        && !matches!(
            &cli.command,
            Cmd::History { .. } | Cmd::Profile { .. } | Cmd::Report { .. } | Cmd::Config { .. }
        )
    {
        if let Err(e) = storage::save_session(&session) {
            eprintln!("Could not save history: {e}");
            exit = 4;
        }
    }
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&session).expect("session is serializable")
        );
    } else if !cli.quiet {
        println!("MAILBENCH  {}\n", session.target);
        for f in &session.findings {
            // Name the item when a session covers several, such as two DKIM keys.
            let target = if f.target == session.target {
                String::new()
            } else {
                format!(" [{}]", f.target)
            };
            println!(
                "{:?}\t{}{target}\t{} ({} ms)",
                f.status, f.test, f.summary, f.duration_ms
            );
            for advice in &f.next_steps {
                println!("  → {advice}");
            }
            let titled = f.evidence.get("title").is_some();
            if titled {
                print_details(&f.evidence);
            }
            if cli.verbose > 0 || (f.status == Status::Info && !titled) {
                println!("{}", serde_json::to_string_pretty(&f.evidence).unwrap());
            }
        }
        println!("\nSession: {}", session.id);
    }
    std::process::exit(exit);
}

/// Facts and rows as aligned text, so results read well without JSON.
fn print_details(evidence: &serde_json::Value) {
    let items = |key: &str| evidence[key].as_array().cloned().unwrap_or_default();
    let get = |item: &serde_json::Value, key: &str| {
        // Message text must not be able to send control codes to the terminal.
        let clean = |c: char| {
            if c.is_control() && c != '\n' {
                '\u{fffd}'
            } else {
                c
            }
        };
        item[key]
            .as_str()
            .unwrap_or("")
            .replace('\r', "")
            .chars()
            .map(clean)
            .collect::<String>()
    };
    for fact in items("facts") {
        let value = get(&fact, "value").replace('\n', &format!("\n{:28}", ""));
        println!("    {:<22}  {value}", get(&fact, "label"));
    }
    for row in items("rows") {
        println!("    {:<9} {}", get(&row, "tag"), get(&row, "value"));
        for line in get(&row, "detail").lines() {
            println!("    {:<9}   {line}", "");
        }
    }
    let output = get(evidence, "output");
    if !output.is_empty() {
        println!();
        for line in output.lines() {
            println!("    {line}");
        }
    }
}
async fn stop_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=term.recv()=>{} }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
