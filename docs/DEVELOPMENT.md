# Development

How to build, test and release Mailbench. The Homebrew formula is called `mailtoolkit`; everything else is called Mailbench.

## Command-line tool

Install stable Rust, plus:

- **Linux:** `build-essential pkg-config cmake libssl-dev` on Ubuntu, or the same tools elsewhere. Red Hat and CentOS systems may work but aren’t tested.
- **Windows:** the Visual Studio C++ build tools.

```sh
cargo build --release -p mailbench
target/release/mailbench check example.com
```

On Windows the file is `target\release\mailbench.exe`.

## Mac app

Needs macOS 14 or newer, Rust and the Xcode command-line tools. Works on Intel Macs too.

```sh
bash scripts/build-macos.sh
open dist/Mailbench.app
```

The script signs the app for your own computer only. Releases use [`sign-macos.sh`](../scripts/sign-macos.sh) to sign it for everyone. While developing, `swift run --package-path macos` also works once you choose the `mailbench` file in Settings.

## Windows app

Needs Rust, the Visual Studio C++ build tools and the .NET 10 SDK.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
dist\Mailbench\Mailbench.exe
```

The folder contains everything the app needs. You can’t build the app on a Mac, but you can check its code and test its logic there:

```sh
dotnet build windows/Mailbench -c Release -t:Typecheck
dotnet test windows/Mailbench.Tests
```

## Tests

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 tests/cli_smoke.py target/release/mailbench
python3 tests/smtp_integration.py target/release/mailbench
swift test --package-path macos
```

They use only local servers and made-up mail.

## Code layout

| Folder | What’s there |
| --- | --- |
| `crates/mailbench-core` | The engine: DNS, SPF, DKIM and DMARC, SMTP and TLS, messages, reports, reputation, the test server, probes and storage |
| `crates/mailbench-cli` | The `mailbench` command and its JSON output |
| `macos` | The Mac app, in SwiftUI. `scripts/make-icon.swift` makes its icon |
| `windows` | The Windows app, in C# and WinUI 3. `Mailbench.Core` holds its logic, `Mailbench` its screens, and `ui-tests` the script that photographs it in CI |
| `examples` | Made-up messages, a report and a profile |
| `docs/PRD.md` | The original product plan, kept as written |

A finding can carry its own `title`, `facts` and `rows`. Both apps draw those for any test, so a new check usually needs no app changes.

[mail-auth](https://docs.rs/mail-auth/0.12.1/mail_auth/) checks SPF, DKIM, DMARC and ARC. Hickory does DNS. TLS uses the operating system’s trusted certificates.

## Test builds

Every passing [CI run](https://github.com/wfinken/mailbench/actions/workflows/ci.yml?query=branch%3Amain+is%3Asuccess) keeps its command-line tools and Mac app for a while, and each [Windows app run](https://github.com/wfinken/mailbench/actions/workflows/windows-app.yml?query=is%3Asuccess) keeps the Windows app. You need to be signed in to GitHub to download them. Mac and Linux tools may need `chmod +x`.

## Release

Pushing a version tag publishes the command-line tool and both apps. [`release.yml`](../.github/workflows/release.yml) does the rest:

```mermaid
flowchart LR
  tag[Push tag vX.Y.Z] --> build[Build, test and<br/>sign the Mac app] --> brew[Trial install<br/>with Homebrew] --> release[GitHub release] --> tap[Update<br/>wfinken/homebrew-tap]
```

1. Set `version` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and merge to `main`.
2. Tag that commit on `main` with the same version and push the tag, for example `git tag v0.2.1 && git push origin v0.2.1`.

Each release also has copies of the apps named `Mailbench-mac.zip` and `Mailbench-windows.zip`. The download buttons on [williamfinken.com](https://williamfinken.com/builds/mailbench) use those names, so don’t rename them.

The workflow stops before publishing if the tag and `Cargo.toml` disagree. If only the last step fails, re-run the failed job.

It needs these repository secrets:

| Secret | What it is |
| --- | --- |
| `HOMEBREW_TAP_DEPLOY_KEY` | The private half of an SSH deploy key with write access to `wfinken/homebrew-tap` |
| `APPLE_CERTIFICATE` | A Developer ID Application certificate and its private key: a `.p12` file in base64 |
| `APPLE_CERTIFICATE_PASSWORD` | The password chosen when exporting that file |
| `APPLE_API_KEY` | The contents of a `.p8` team key from App Store Connect, with the Developer role |
| `APPLE_API_KEY_ID`, `APPLE_API_ISSUER_ID` | The two IDs shown beside that key |

Pull requests sign the Mac app but don’t send it to Apple, because Apple’s check can take hours. Only a release does that, and it stops if the certificate is missing or Apple doesn’t accept the app. The formula there is generated, so change [`homebrew-formula.sh`](../scripts/homebrew-formula.sh) instead of editing it.

Pull requests that change the packaging build and trial-install the same files without publishing.
