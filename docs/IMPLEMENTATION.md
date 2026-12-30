# Implementation and release status

This is an initial source implementation of the PRD, not completion of every milestone. Do not label it v1-ready until the remaining acceptance criteria below have been implemented and tested.

## Implemented source

- Cargo workspace with shared Rust library and CLI.
- DNS record queries, MX ordering/null MX/target resolution/CNAME detection, reverse DNS and forward confirmation; custom resolver and TCP for DNS queries.
- SPF TXT inspection; independent IP evaluation through mail-auth. DKIM key parsing for RSA/Ed25519 and independent message verification. DMARC DNS policy checks and message evaluation with explicit original SMTP identity.
- Native SMTP with bounded replies and overall timeout, EHLO/HELO fallback, STARTTLS/implicit TLS, platform certificate and hostname verification, certificate metadata, AUTH PLAIN on verified TLS, source-IP binding, transcript capture, DATA dot-stuffing, and rejection handling.
- Plain/HTML UTF-8 message builder, correlation UUID, custom headers, native sending, Swaks command preview/execution, message/header/MIME inspection.
- JSON contract, TOML profiles, opt-in private history, basic session comparison, Markdown/HTML/JSON reports, dependency checks.
- Native SwiftUI app with structured results (DNS records, policy tags, certificate, transcript, JSON), a detail inspector, a live command line, a Settings window, menu commands, history and profiles, command copy, process cancellation and Keychain password storage.
- Domain policies: MTA-STS, TLS-RPT, DANE, BIMI, mail app setup, DKIM selector discovery, a recursive SPF tree with its lookup count, and a DNS record builder.
- Reputation: IP and domain blocklists (each confirmed against the list’s own test entry), network owner, and domain registration.
- Message analysis: delivery path, DKIM failure explanations, ARC, phishing signs, bulk sender rules, S/MIME and PGP detection, comparison, scrubbing, bounce explanations, and `.msg`, `.mbox` and `winmail.dat` reading.
- DMARC aggregate and TLS-RPT report reading.
- A local test server with failure behaviors, and authorized probes for relay, VRFY/EXPN, recipient checks, STARTTLS injection, old TLS and SMTP smuggling.
- Unit tests and offline CLI integration checks; Ubuntu/macOS CI configuration.

## Known limitations and required follow-up

1. The authoring environment lacks Rust and Swift. Compilation and automated tests run in GitHub Actions on Ubuntu 22.04, Ubuntu 24.04, macOS 26, and Windows Server 2025. Manual UI testing and full PRD acceptance remain release gates.
2. SPF `check` validates record syntax using the authentication library. It also shows the include tree and counts lookups against the limit of 10. The matched mechanism isn’t shown. `test` delegates the protocol result to mail-auth.
3. Authentication uses the system resolver; custom resolver support is currently restricted to explicit DNS queries. DNS AA flags/raw wire packets and independent DNSSEC validation are unavailable. NXDOMAIN and NODATA are reported as WARN or FAIL findings with the answer type in evidence; ERROR is reserved for transport and server failures. Names are queried exactly as given, without the system search list.
4. DKIM verification exposes provider evidence, and `message analyze` looks for the added footer, banner or subject tag that broke a signature. The DNS validator does not yet enforce all optional key tags or cryptographically validate Ed25519 curve points. Signed golden fixtures, tampered-body fixtures, recursion/lookup-limit tests, and domain-alignment fixtures are required.
5. DMARC DNS inspection falls back to parent domains and names the domain that supplied the policy; it does not consult the Public Suffix List or check external report authorization. Independent message evaluation is delegated to mail-auth. Distinguish no-policy, temporary DNS failure, and alignment failure more precisely in displayed results.
6. Connection IO errors and session timeouts are reported as ERROR; protocol and certificate assertion failures as FAIL. Native TLS does not expose negotiated cipher/protocol or full chain here; those fields remain null. Add explicit protocol selection, chain/SAN views, LOGIN, secure prompt, IPv4/IPv6 selection, and live incremental IPC. Local integration fixtures cover STARTTLS, custom CA trust, untrusted certificates, implicit TLS, recipient rejection, AUTH redaction, and timeouts. The fixture also asserts hostname-mismatch rejection; more protocol edge cases remain required.
7. Native sending does not support attachments, multipart alternatives, SMTPUTF8 envelopes, DSN or behavioral tests. Swaks builder is intentionally constrained and not an arbitrary-argument passthrough. Authentication with Swaks, richer headers and attachments remain to implement.
8. Profile sending, global defaults, overrides, secure prompt, auto-retention, selective report redaction, search, polished diff presentation and export bundles remain. Report exports contain raw evidence and must be reviewed before sharing. Large history lists are not paginated.
9. macOS builds and protocol tests pass; manual UI/accessibility testing remains. Profile editing, MIME part tables, report redaction UI and automated UI tests remain. History and profile lists support opening/rerunning entries; DKIM and DMARC views can independently verify received files. Keychain entries support saving, loading, and deletion. CLI signal handling cancels the active future and terminates a running Swaks child; cancellation cannot recall an accepted message. Arbitrary descendant process groups are not managed. The Windows app has the same screens; CI opens it, runs public DNS checks and photographs it, but its Credential Manager entries, file pickers, real sending and accessibility still need a person to test them.
10. PRD v0.2/v0.3 capabilities remain: sink adapter interface and implementations, end-to-end verify, suites/assertions, Halon API adapter and recipe workflows.
11. Cargo.lock pins the resolved dependency graph. CI produces platform CLI artifacts, a locally signed macOS app ZIP and an unsigned Windows app folder after tests pass. Version tags publish the CLI and both apps to GitHub Releases, and the CLI to Homebrew. Releases sign and notarize the Mac app. There is no SBOM, and the Windows app isn’t signed. Ubuntu 22.04/24.04, macOS 26 arm64 and Windows Server 2025 x86_64 form the automated build and test matrix. The app targets macOS 14, which GitHub no longer offers for testing. See [validation details](VALIDATION.md). RHEL-family support is provisional; no retired CentOS release is promised.
12. The old-TLS probe depends on what the local system can offer, so a failed connection isn’t proof that a server refuses TLS 1.0 or 1.1. Blocklists that refuse the resolver are reported as unknown. Phishing signs are hints, not a verdict. Scrubbed messages need a human check before sharing.
13. Inbox placement tests, mailbox warmup, bulk address verification, load testing and paid reputation services are left out on purpose.

## Validation gates

- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo build --release -p mailbench`
- `python3 tests/cli_smoke.py target/release/mailbench`
- `swift build --package-path macos`
- `swift test --package-path macos`
- `dotnet test windows/Mailbench.Tests`
- `windows/ui-tests/screens.ps1` on Windows, then a look at its screenshots
- Manual Windows app, Credential Manager, file picker, cancellation, Narrator and keyboard review.
- Manual macOS app, Keychain, cancellation, VoiceOver and keyboard review.
- Authorized lab SMTP/TLS/authentication and sink-delivery fixture coverage.
