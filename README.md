# MailToolkit / Mailbench

A local-first email infrastructure diagnostic workbench: Rust engine and CLI, with native apps for macOS (SwiftUI) and Windows (WinUI 3). Mailbench is the PRD working name and executable; MailToolkit is the repository.

**Status: tested initial MVP implementation; the full PRD roadmap is not complete.** [Builds and automated tests pass](docs/VALIDATION.md) on Ubuntu 22.04/24.04, macOS 26 and Windows Server 2025. Consult [implementation status](docs/IMPLEMENTATION.md) for remaining requirements. There is no telemetry, cloud backend, or automatic report upload. Some lookups use outside services; see [what leaves your computer](#what-leaves-your-computer).

## What it can do

| You have | Mailbench can |
| --- | --- |
| A domain | Check MX, SPF, DKIM, DMARC, MTA-STS, TLS reporting, DANE, BIMI and mail app setup, show the full SPF tree, look for common DKIM selectors, and write the records you’re missing |
| An IP address | Check blocklists, network owner and reverse DNS |
| A message (`.eml`, `.msg` or one-message `.mbox`) | Trace its route, explain a broken DKIM signature, spot phishing signs, check bulk sender rules, compare two copies, or make a copy that’s safe to share |
| A bounce or an error | Explain what it means and what to do next |
| A DMARC or TLS report | Show who sends as you, and what failed |
| An app that sends mail | Catch its mail on your own computer, and pretend to be a full, busy or greylisting server |
| A mail server you run | Test connections, certificates and sending, then probe for open relay, SMTP smuggling and STARTTLS injection |

## Install

With [Homebrew](https://brew.sh), on macOS or Linux (Intel/AMD or ARM):

```sh
brew install wfinken/tap/mailtoolkit
mailbench check example.com
```

This installs the command-line tool, `mailbench`. `brew upgrade mailtoolkit` updates it. The desktop apps aren't in Homebrew yet.

Or download a file from the [releases page](https://github.com/wfinken/mailtoolkit/releases). From version 0.2.0, each release has:

| For | App | Command-line tool |
| --- | --- | --- |
| Mac, Apple Silicon | `Mailbench-app-…-macos-arm64.zip` | `mailbench-…-macos-arm64.tar.gz` |
| Mac, Intel | [Build it](#build) | `mailbench-…-macos-x64.tar.gz` |
| Windows, Intel/AMD | `Mailbench-app-…-windows-x64.zip` | `mailbench-…-windows-x64.zip` |
| Linux, Intel/AMD | – | `mailbench-…-linux-x64.tar.gz` |
| Linux, ARM | – | `mailbench-…-linux-arm64.tar.gz` |

The Linux files work on Ubuntu 22.04 and other distributions with glibc 2.35 or newer. The Mac app needs macOS 14 or newer.

The apps aren't signed by Apple or Microsoft, so your computer will warn you the first time:

- **Mac:** try to open the app, then go to System Settings > Privacy & Security and choose **Open Anyway**.
- **Windows:** unzip the whole folder and open `Mailbench.exe`. If a warning appears, choose **More info**, then **Run anyway**.

## Development builds

For changes that aren't in a release yet, download development builds from the artifacts section of the newest passing [CI run on `main`](https://github.com/wfinken/mailtoolkit/actions/workflows/ci.yml?query=branch%3Amain+is%3Asuccess):

- `Mailbench-macos-app`: Apple Silicon app ZIP (macOS 14+).
- `mailbench-macos-26`: standalone Apple Silicon CLI.
- `mailbench-ubuntu-22.04` and `mailbench-ubuntu-24.04`: x86_64 Linux CLIs.
- `mailbench-windows-2025`: x86_64 Windows CLI (`mailbench.exe`).

The Windows app, `Mailbench-windows-app`, comes from the newest passing [Windows app run](https://github.com/wfinken/mailtoolkit/actions/workflows/windows-app.yml?query=is%3Asuccess) (64-bit Intel/AMD). Unzip it and open `Mailbench.exe`. It isn't signed, so Windows may warn you the first time.

GitHub may require sign-in to download artifacts. CLI files extracted from Actions archives may need `chmod +x mailbench`. These are development artifacts; the app is locally signed, not Developer ID signed or notarized.

## Build

Install stable Rust (including Cargo). Linux builds require a C toolchain, pkg-config, CMake, and OpenSSL development headers (`build-essential pkg-config cmake libssl-dev` on Ubuntu). Then:

```sh
cargo build --release -p mailbench
cargo test --workspace
python3 tests/cli_smoke.py target/release/mailbench
mkdir -p ~/.local/bin
install -m 755 target/release/mailbench ~/.local/bin/mailbench
```

Ensure `~/.local/bin` exists and is on PATH. The CLI runs independently of the macOS app. Swaks is optional; native SMTP sending does not need it. RHEL/Rocky/Alma and CentOS Stream builds are provisional and not covered by CI.

On Windows, install Rust with the Visual Studio C++ build tools, run the same `cargo build` command, and use `target\release\mailbench.exe`.

To build the Windows app, also install the .NET 10 SDK, then:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
dist\Mailbench\Mailbench.exe
```

The app folder contains the engine, .NET and the Windows App SDK, so nothing else needs installing. The app can't be built on a Mac, but its code can be checked and its logic tested there:

```sh
dotnet build windows/Mailbench -c Release -t:Typecheck
dotnet test windows/Mailbench.Tests
```

On macOS 14+, install Xcode command-line tools and Rust, then:

```sh
bash scripts/build-macos.sh
open dist/Mailbench.app
```

The app bundle contains the Rust engine. For development, `swift run --package-path macos` also works after selecting the engine binary in Settings. The build script signs locally, without notarization. Public distribution requires an Apple signing identity and notarization. Successful CI runs also provide an Apple Silicon (arm64) macOS app ZIP artifact. Intel Mac users can build the app locally with the same script.

## Release

Pushing a version tag publishes the CLI and both apps. [`release.yml`](.github/workflows/release.yml) does the rest:

```mermaid
flowchart LR
  tag[Push tag vX.Y.Z] --> build[Build and test<br/>macOS, Linux and Windows] --> brew[Trial install<br/>with Homebrew] --> release[GitHub release] --> tap[Update<br/>wfinken/homebrew-tap]
```

1. Set `version` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and merge to `main`.
2. Tag that commit on `main` with the same version and push the tag: `git tag v0.2.0 && git push origin v0.2.0`.

The workflow stops before publishing if the tag and `Cargo.toml` disagree. If only the last step fails, re-run the failed job.

It needs one repository secret, `HOMEBREW_TAP_DEPLOY_KEY`: the private half of an SSH deploy key with write access to `wfinken/homebrew-tap`. The formula in the tap is generated, so change [`homebrew-formula.sh`](scripts/homebrew-formula.sh) instead of editing it there.

Pull requests that change the packaging build and trial-install the same files without publishing.

## Common workflows

```sh
mailbench check example.com --selector halon --ip 192.0.2.20
mailbench check example.com --smtp smtp.example.com:25 --json --save
mailbench dns query example.com TXT --resolver 192.0.2.53 --tcp
mailbench mx example.com
mailbench ptr 192.0.2.20
mailbench spf check example.com
mailbench spf test example.com --ip 192.0.2.20 --mail-from test@example.com
mailbench dkim check example.com --selector halon
mailbench dkim verify received.eml
mailbench dmarc check example.com
mailbench dmarc evaluate received.eml --ip 192.0.2.20 --ehlo mail.example.com --mail-from test@example.com
mailbench smtp test smtp.example.com:25
mailbench tls smtp.example.com:465
mailbench headers received.eml
cat received.eml | mailbench message inspect -
```

`check` sends no mail. SMTP connections occur only with an explicit `--smtp` target or a selected profile. SMTP and TLS default to required STARTTLS, with implicit TLS automatically selected for port 465. `--tls-mode off` and `--no-verify` produce warnings; AUTH is forbidden unless TLS is verified. The timeout bounds the whole SMTP session, not each read. Use `--ca-file /path/to/lab-ca.pem` to trust a specific laboratory CA while retaining hostname verification.

```sh
mailbench send smtp.example.com:587 \
  --from test@example.com --to sink@example.net \
  --username test-user --password-env MAILBENCH_SMTP_PASSWORD
mailbench send smtp.example.com:25 --from test@example.com --to sink@example.net --dry-run
mailbench swaks smtp.example.com:25 --from test@example.com --to sink@example.net --dry-run
```

`send` transmits one message unless `--dry-run` is supplied. Passwords come from a named environment variable or `--password-stdin`; there is no password argument. SMTP transcripts omit AUTH payloads and DATA bodies. The Swaks builder exposes a constrained set of arguments and never invokes a shell. Swaks raw output can contain message content; review before sharing.

### Domains, reputation and reports

```sh
mailbench policies example.com
mailbench dkim discover example.com
mailbench mx example.com --probe
mailbench reputation 192.0.2.20
mailbench records example.com --mx --include _spf.google.com --policy none
mailbench aggregate examples/dmarc-report.xml
```

`records` prints DNS records for you to publish; it never changes DNS. `aggregate` reads XML, JSON, zip and gzip reports, or the email that carried them. Many blocklists refuse public DNS services, and Mailbench shows those as “no answer”, never as clean. If you see that, use `--resolver` with your provider’s DNS server or your own.

### Messages and bounces

```sh
mailbench message analyze examples/suspicious.eml
mailbench message compare examples/suspicious-as-sent.eml examples/suspicious.eml
mailbench message scrub received.eml --output safe-to-share.eml
mailbench message convert outlook.msg --output message.eml
mailbench message extract received.eml --output attachments
mailbench bounce --text "550 5.7.26 This mail is unauthenticated"
```

These commands never overwrite a file. Read a scrubbed copy before you share it: Mailbench replaces what it recognizes, but can’t promise it found everything.

### Catch mail from your own app

```sh
mailbench listen
mailbench listen --behavior greylist --count 1
```

Point your app at `127.0.0.1:2525`, without encryption unless you give `--cert` and `--key`. Mail is never delivered. `--behavior` makes the server refuse, delay or drop mail, so you can see how your app copes. It only accepts connections from your own computer unless you add `--allow-remote`.

### Probe a server you run

```sh
mailbench probe mail.example.com:25 --authorized --domain example.com --to test@example.com
```

These checks can look like an attack, so they need `--authorized`. Only use them on a server you run or have permission to test. The relay check stops before any message is sent. The smuggling check needs `--to`, and a vulnerable server may deliver a short test message there.

## What leaves your computer

Files you open are never uploaded. These lookups do reach other people’s servers:

| Command | Who sees what |
| --- | --- |
| Any DNS check | Your DNS resolver sees the names you look up |
| `message analyze` | DNS lookups for DKIM and ARC keys; add `--offline` to stop them |
| `reputation` | Blocklists and Team Cymru see the IP address or domain; rdap.org and the domain registry see the domain |
| `policies` | The domain’s own site is asked for its MTA-STS policy |
| `smtp`, `tls`, `send`, `probe`, `mx --probe` | The mail server sees a connection from you |

## Profiles and history

```sh
mailbench profile import examples/customer-a.toml
mailbench profile list
mailbench check --profile customer-a --save
mailbench history list
mailbench history show SESSION_UUID
mailbench history diff BEFORE_UUID AFTER_UUID
mailbench report SESSION_UUID --format html --output report.html
mailbench history delete SESSION_UUID
mailbench history clear --yes
mailbench config path
mailbench config validate
mailbench doctor
```

The CLI and both apps use `MAILBENCH_CONFIG_DIR`, then `$XDG_CONFIG_HOME/mailbench`, then `~/.config/mailbench` (`%APPDATA%\Mailbench` on Windows). History is opt-in, written with private file permissions on Unix and the folder's own permissions on Windows, and retains raw customer infrastructure data until deleted. Profiles use TOML with secret environment-variable references; they reject unknown fields such as plaintext passwords. Sending from profiles and retention policies are follow-up work.

## Machine-readable contract

`--json` emits one schema-version-1 session object. Each finding contains test, target, status, summary, evidence, next steps, and duration. Unknown or unavailable facts are not synthesized. Raw third-party library debug details are evidence, not stable API fields. `--quiet`, `--verbose`, and `--no-color` are accepted; output currently contains no ANSI escapes.

Exit codes: 0 no warning/failure/error; 1 failed assertion; 2 warning; 3 argument/configuration error; 4 network/system error. A missing DNS record is a warning or failure, not a system error. Skipped tests are not passes: always inspect findings when deciding readiness. No internal-error code 5 is emitted yet. Clap syntax errors are printed to stderr, including when `--json` was requested.

## Architecture

- `crates/mailbench-core`: typed result contract, DNS, authentication, SMTP/TLS, message parsing/building and analysis, reputation, reports, a local test server, SMTP probes, Swaks, local storage.
- `crates/mailbench-cli`: CLI orchestration and JSON interface.
- `macos`: SwiftUI app: target bar, options, results with inspector, transcript and JSON views, history, profiles, Settings, menu commands, Keychain integration. `scripts/make-icon.swift` regenerates its icon.
- `windows`: WinUI 3 app with the same tools, built in C#. `Mailbench.Core` holds its logic, `Mailbench` its screens, and `ui-tests` the script that drives and photographs it in CI. SMTP passwords go in Windows Credential Manager.
- `examples`: made-up messages, a report and a profile to try.
- `docs/PRD.md`: original supplied PRD, preserved verbatim.
- `docs/IMPLEMENTATION.md`: scope, validation status, and outstanding requirements.

Both apps run the CLI with `--json` and draw whatever it returns. A finding can carry its own `title`, `facts` and `rows`, so a new check needs no new drawing code.

```mermaid
flowchart LR
  mac[Mac app] --> cli[mailbench CLI]
  win[Windows app] --> cli
  cli --> core[mailbench-core]
  core --> net[DNS, SMTP and web lookups]
  core --> files[Messages and reports]
```

Mail authentication delegates to [mail-auth](https://docs.rs/mail-auth/0.12.1/mail_auth/). DNS uses Hickory; native TLS uses platform trust through native-tls. No Halon-specific configuration changes are made.
