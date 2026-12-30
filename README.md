# Mailbench

[![Release](https://img.shields.io/github/v/release/wfinken/mailtoolkit)](https://github.com/wfinken/mailtoolkit/releases)
[![CI](https://github.com/wfinken/mailtoolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wfinken/mailtoolkit/actions/workflows/ci.yml)
![Platforms: macOS, Windows, Linux](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-blue)
![Built with Rust, Swift and C#](https://img.shields.io/badge/built%20with-Rust%20%7C%20Swift%20%7C%20C%23-orange)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Mailbench finds out why email isn’t working. It checks domains, mail servers and messages, then says in plain language what’s wrong and what to do next.

Use the Mac app, the Windows app or the `mailbench` command. There’s no account, no telemetry and no cloud service behind it.

![The Mac app’s Test Server, showing what it found in a message it just received](docs/images/mac-app.jpg)

## What it can do

| You have | Mailbench can |
| --- | --- |
| A domain | Check its mail setup: MX, SPF, DKIM, DMARC, MTA-STS, TLS reporting, DANE and BIMI. Write the records you’re missing |
| An IP address | Check blocklists, who owns the network, and reverse DNS |
| A message | Trace its route, explain a broken signature, spot phishing signs, compare two copies, or make a copy that’s safer to share |
| A bounce or an error | Explain what it means and what to do |
| A DMARC or TLS report | Show who sends as you, and what failed |
| An app that sends mail | Catch its mail on your own computer, or act like a full, busy or unfriendly server |
| A mail server you run | Test connections, certificates and sending, and look for known security holes |

## Install

**Mac or Linux, with [Homebrew](https://brew.sh)** (command-line tool only):

```sh
brew install wfinken/tap/mailtoolkit
```

**Or download a file** from the [releases page](https://github.com/wfinken/mailtoolkit/releases). From version 0.2.0, each release has:

| For | App | Command-line tool |
| --- | --- | --- |
| Mac, Apple Silicon | `Mailbench-app-…-macos-arm64.zip` | `mailbench-…-macos-arm64.tar.gz` |
| Mac, Intel | [Build it](docs/DEVELOPMENT.md#mac-app) | `mailbench-…-macos-x64.tar.gz` |
| Windows, Intel/AMD | `Mailbench-app-…-windows-x64.zip` | `mailbench-…-windows-x64.zip` |
| Linux, Intel/AMD | – | `mailbench-…-linux-x64.tar.gz` |
| Linux, ARM | – | `mailbench-…-linux-arm64.tar.gz` |

The Mac app needs macOS 14 or newer. The Linux files work on Ubuntu 22.04 and other systems with glibc 2.35 or newer.

- **Mac:** from version 0.2.1, the app is signed and checked by Apple, so it opens normally. For 0.2.0, go to System Settings > Privacy & Security and choose **Open Anyway**.
- **Windows:** unzip the whole folder and open `Mailbench.exe`. The app isn’t signed, so if a warning appears, choose **More info**, then **Run anyway**.

## Try it

```sh
mailbench check example.com
```

The files in [`examples`](examples) are made up, so you can try these from a copy of this repository without using real mail:

```sh
mailbench message analyze examples/suspicious.eml
mailbench message compare examples/suspicious-as-sent.eml examples/suspicious.eml
mailbench aggregate examples/dmarc-report.xml
```

## How it works

Both apps run the `mailbench` command and draw what it returns, so all three give the same answers.

```mermaid
flowchart LR
  mac[Mac app] --> cli[mailbench command]
  win[Windows app] --> cli
  cli --> core[Rust engine]
  core --> net[DNS, mail servers and web lookups]
  core --> files[Messages and reports on your computer]
```

## Commands

Add `--help` to any command to see its options.

### Domains and DNS

```sh
mailbench check example.com --selector s1 --ip 192.0.2.20
mailbench policies example.com
mailbench spf check example.com
mailbench spf test example.com --ip 192.0.2.20 --mail-from test@example.com
mailbench dkim check example.com --selector s1
mailbench dkim discover example.com
mailbench dmarc check example.com
mailbench mx example.com --probe
mailbench ptr 192.0.2.20
mailbench dns query example.com TXT --resolver 192.0.2.53 --tcp
mailbench records example.com --mx --include _spf.google.com --policy none
```

- `check` never sends mail. It connects to a mail server only if you add `--smtp` or use a profile that names one.
- `dkim discover` tries common selector names. It can’t prove that none exist.
- `records` prints records for you to publish. It never changes DNS.

### Reputation

```sh
mailbench reputation 192.0.2.20
mailbench reputation example.com --resolver 192.0.2.53
```

Many blocklists refuse public DNS services. Mailbench shows those as “no answer”, never as clean. If you see that, use `--resolver` with your provider’s DNS server or your own.

### Messages, bounces and reports

```sh
mailbench message analyze received.eml
mailbench message scrub received.eml --output share.eml
mailbench message convert outlook.msg --output message.eml
mailbench message extract received.eml --output attachments
mailbench dkim verify received.eml
mailbench dmarc evaluate received.eml --ip 192.0.2.20 --ehlo mail.example.com --mail-from test@example.com
mailbench bounce --text "550 5.7.26 This mail is unauthenticated"
mailbench aggregate report.xml.gz
```

- Messages can be `.eml`, `.msg` or an `.mbox` holding one message.
- Reports can be XML, JSON, zip or gzip, or the email that carried them.
- `scrub`, `convert` and `extract` never overwrite a file.
- Read a scrubbed copy before you share it. Mailbench replaces what it recognizes, but can’t promise it found everything.

### Mail servers

```sh
mailbench smtp test smtp.example.com:25
mailbench tls smtp.example.com:465
mailbench send smtp.example.com:587 --from test@example.com --to you@example.net \
  --username test-user --password-env MAILBENCH_SMTP_PASSWORD
mailbench send smtp.example.com:25 --from test@example.com --to you@example.net --dry-run
```

- Connections must be encrypted and verified unless you say otherwise with `--tls-mode off` or `--no-verify`. Mailbench won’t send a password without both.
- Use `--ca-file` to trust your own test certificate authority.
- Passwords come from an environment variable or `--password-stdin`, never from the command itself. Transcripts leave out passwords and message bodies.
- `swaks` takes similar options if you have [Swaks](https://www.jetmore.org/john/code/swaks/) installed. Its raw output can include message content.

### Catch mail from your own app

```sh
mailbench listen
mailbench listen --behavior greylist --count 1
```

Point your app at `127.0.0.1:2525`, without encryption unless you give `--cert` and `--key`. Mail is never delivered. Use `--behavior` to refuse, delay or drop mail and see how your app copes. Other computers can’t connect unless you add `--allow-remote`.

### Probe a server you run

```sh
mailbench probe mail.example.com:25 --authorized --domain example.com --to test@example.com
```

This looks for open relay, SMTP smuggling, STARTTLS injection, old TLS versions and leaked addresses. It can look like an attack, so only use it on a server you run or may test; `--authorized` confirms that.

The relay check stops before any message is sent. The smuggling check needs `--to`, and a vulnerable server may deliver a short test message there.

### Profiles and history

```sh
mailbench profile import examples/customer-a.toml
mailbench check --profile customer-a --save
mailbench history list
mailbench history diff BEFORE_ID AFTER_ID
mailbench report SESSION_ID --format html --output report.html
mailbench history clear --yes
```

- A profile saves the settings for a domain you check often. It holds the name of a password’s environment variable, never the password.
- Results are only kept if you add `--save`. They can include private server details, so review a report before you share it.
- Files live in `~/.config/mailbench`, or `%APPDATA%\Mailbench` on Windows. Set `MAILBENCH_CONFIG_DIR` to use another folder.
- The apps can store SMTP passwords in the macOS Keychain or Windows Credential Manager.

## What leaves your computer

Files you open are never uploaded. These lookups do reach other people’s servers:

| Command | Who sees what |
| --- | --- |
| Any DNS check | Your DNS resolver sees the names you look up |
| `message analyze` | DNS lookups for signature keys. Add `--offline` to stop them |
| `reputation` | Blocklists and Team Cymru see the IP address or domain. rdap.org and the domain registry see the domain |
| `policies` | The domain’s own website is asked for its MTA-STS policy |
| `smtp`, `tls`, `send`, `probe`, `mx --probe` | The mail server sees a connection from you |

## Use it in scripts

Add `--json` for one JSON object with a `schema_version` and a list of findings. Each finding has a test, target, status, summary, evidence, next steps and duration.

| Exit code | Meaning |
| --- | --- |
| 0 | No problems found |
| 1 | A check failed |
| 2 | A check gave a warning |
| 3 | An option or setting is wrong |
| 4 | A network or system error |

A skipped check isn’t a pass, so read the findings before you call something ready. Mistyped options print plain text, even with `--json`.

## Where things stand

Mailbench works and is tested, but it’s young. Next up:

- Attachments and more sign-in methods when sending
- Report redaction, and automatic clean-up of old results
- A signed Windows app, so the first-launch warning goes away

[Implementation status](docs/IMPLEMENTATION.md) has the full list, and [validation](docs/VALIDATION.md) says what has and hasn’t been tested.

## Build it yourself

With [Rust](https://rustup.rs) installed:

```sh
cargo build --release -p mailbench
```

[Development](docs/DEVELOPMENT.md) covers the apps, tests, code layout and releases.
