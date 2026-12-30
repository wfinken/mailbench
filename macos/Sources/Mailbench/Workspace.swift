import SwiftUI

enum Preference {
    static let enginePath = "enginePath", saveHistory = "saveHistory", timeout = "timeout", ehlo = "ehlo", selector = "selector", appearance = "appearance"
    static let defaultEHLO = "mailbench.local"
    static let defaultTimeout = 10
}

enum Appearance: String, CaseIterable, Identifiable {
    case dark, light, system
    var id: Self { self }
    var colorScheme: ColorScheme? {
        switch self {
        case .dark: return .dark
        case .light: return .light
        case .system: return nil
        }
    }
}

/// Form values shared by the tools, so a domain typed in one is ready in the next.
struct Inputs: Equatable {
    enum Source: String { case dns, message }
    enum TLS: String, CaseIterable, Identifiable {
        case automatic, starttls, implicit, off
        var id: Self { self }
        var title: String {
            switch self {
            case .automatic: return "Automatic"
            case .starttls: return "STARTTLS"
            case .implicit: return "Implicit TLS"
            case .off: return "None"
            }
        }
    }
    var domain = "", host = "", ip = "", selector = "", ehlo = Preference.defaultEHLO
    var recordType = "A", resolver = "", tcp = false
    var tls = TLS.automatic
    var source = Source.dns
    var file: URL?
    var authenticate = false
    var sender = "", recipient = "", subject = "[MAILBENCH] SMTP Test", body = "Mailbench implementation test."
    var html = false, swaks = false
    var username = "", password = ""

    /// Which file field an open panel fills in.
    enum FileSlot { case message, after, report }
    enum Behavior: String, CaseIterable, Identifiable {
        case accept, greylist, reject, tempfail, full, rejectContent = "reject-content", drop, busy
        var id: Self { self }
        var title: String {
            switch self {
            case .accept: return "Accept Mail"
            case .greylist: return "Refuse Once, Then Accept"
            case .reject: return "Unknown User (550)"
            case .tempfail: return "Temporary Error (451)"
            case .full: return "Mailbox Full (452)"
            case .rejectContent: return "Refuse as Spam (554)"
            case .drop: return "Drop the Connection"
            case .busy: return "Too Busy (421)"
            }
        }
    }
    var lookup = "", failure = "", after: URL?, report: URL?
    var checkKeys = true, connect = false
    var port = "2525", behavior = Behavior.accept, signIn = false
    var mailbox = "", relayTo = ""
    var senders = "", services = "", usesMX = true, policy = "none", reportTo = "", policyHosts = ""

    func usesFile(_ tool: Tool) -> Bool {
        [.message, .compare, .scrub, .reports].contains(tool) || ([.dkim, .dmarc].contains(tool) && source == .message)
    }
    /// Repeats a flag for each item in a list typed with spaces or commas.
    private func each(_ flag: String, _ value: String) -> [String] {
        value.split { $0 == "," || $0.isWhitespace }.flatMap { [flag, String($0)] }
    }

    static let recordTypes = ["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "SRV", "CAA", "PTR"]

    private func trimmed(_ value: String) -> String { value.trimmingCharacters(in: .whitespacesAndNewlines) }
    private func option(_ flag: String, _ value: String) -> [String] {
        trimmed(value).isEmpty ? [] : [flag, trimmed(value)]
    }
    var usesPassword: Bool { !swaks && !trimmed(username).isEmpty }

    /// Engine arguments for a tool, or nil while required fields are missing.
    func arguments(for tool: Tool, dryRun: Bool = false) -> [String]? {
        let domain = trimmed(domain), host = trimmed(host), ip = trimmed(ip), selector = trimmed(selector)
        let ehlo = trimmed(ehlo).isEmpty ? Preference.defaultEHLO : trimmed(ehlo)
        let connection = ["--ehlo", ehlo] + (tls == .automatic ? [] : ["--tls-mode", tls.rawValue])
        let envelope = ["--ip", ip, "--mail-from", trimmed(sender), "--ehlo", ehlo]
        let hasEnvelope = !ip.isEmpty && !trimmed(sender).isEmpty
        switch tool {
        case .domain:
            guard !domain.isEmpty else { return nil }
            return ["check", domain] + option("--selector", selector) + option("--ip", ip) + option("--smtp", host)
        case .dns:
            guard !domain.isEmpty else { return nil }
            return ["dns", recordType.lowercased(), domain] + option("--resolver", resolver) + (tcp ? ["--tcp"] : [])
        case .mx:
            return domain.isEmpty ? nil : ["mx", domain] + (connect ? ["--probe", "--ehlo", ehlo] : [])
        case .policies:
            return domain.isEmpty ? nil : ["policies", domain]
        case .reputation:
            return trimmed(lookup).isEmpty ? nil : ["reputation", trimmed(lookup)] + option("--resolver", resolver)
        case .reports:
            return report.map { ["aggregate", $0.path] }
        case .compare:
            guard let file, let after else { return nil }
            return ["message", "compare", file.path, after.path]
        case .scrub:
            return file.map { ["message", "scrub", $0.path] }
        case .bounce:
            return trimmed(failure).isEmpty ? nil : ["bounce", "--text", trimmed(failure)]
        case .listen:
            guard let number = UInt16(trimmed(port)), number > 0 else { return nil }
            return ["listen", "--bind", String(number), "--behavior", behavior.rawValue, "--count", "1", "--for", "300"] + (signIn ? ["--auth"] : [])
        case .probe:
            guard !host.isEmpty else { return nil }
            return ["probe", host, "--authorized"] + connection + option("--domain", domain) + option("--to", mailbox) + option("--relay-to", relayTo)
        case .records:
            guard !domain.isEmpty else { return nil }
            return ["records", domain] + (usesMX ? ["--mx"] : []) + each("--ip", senders) + each("--include", services)
                + ["--policy", policy] + option("--report-to", reportTo) + each("--mta-sts", policyHosts)
        case .ptr:
            return ip.isEmpty ? nil : ["ptr", ip]
        case .spf:
            guard !domain.isEmpty else { return nil }
            return ip.isEmpty ? ["spf", "check", domain] : ["spf", "test", domain, "--ip", ip, "--ehlo", ehlo]
        case .dkim:
            if source == .message { return file.map { ["dkim", "verify", $0.path] } }
            guard !domain.isEmpty else { return nil }
            return selector.isEmpty ? ["dkim", "discover", domain] : ["dkim", "check", domain, "--selector", selector]
        case .dmarc:
            if source == .message { return hasEnvelope ? file.map { ["dmarc", "evaluate", $0.path] + envelope } : nil }
            return domain.isEmpty ? nil : ["dmarc", "check", domain]
        case .smtp:
            return host.isEmpty ? nil : ["smtp", "test", host] + connection
        case .tls:
            return host.isEmpty ? nil : ["tls", host] + connection
        case .send:
            guard !host.isEmpty, !trimmed(sender).isEmpty, !trimmed(recipient).isEmpty else { return nil }
            var arguments = [swaks ? "swaks" : "send", host, "--from", trimmed(sender), "--to", trimmed(recipient), "--subject", subject, "--body", body] + connection
            if html && !swaks { arguments.append("--html") }
            if usesPassword { arguments += ["--username", trimmed(username), "--password-stdin"] }
            if dryRun { arguments.append("--dry-run") }
            return arguments
        case .message:
            guard let file else { return nil }
            if authenticate { return hasEnvelope ? ["auth", file.path] + envelope : nil }
            return ["message", "analyze", file.path] + (checkKeys ? [] : ["--offline"])
        case .history, .profiles:
            return nil
        }
    }
}

@MainActor
final class Workspace: ObservableObject {
    struct Outcome {
        var session: Session?
        var error: String?
        var command = ""
    }
    @Published var tool: Tool? = .domain
    @Published var inputs: Inputs
    @Published private(set) var outcomes: [Tool: Outcome] = [:]
    @Published private(set) var running: Tool?
    @Published var sessions: [Session] = []
    @Published var profiles: [Profile] = []
    @Published private(set) var loaded: Set<Tool> = []
    @Published var libraryError: String?
    @Published var confirmingSend = false
    @Published var choosingFile = false
    private(set) var fileSlot = Inputs.FileSlot.message
    /// Incremented to move the cursor to the target field.
    @Published var focusRequests = 0
    private var task: Task<Void, Never>?

    init() {
        var inputs = Inputs()
        let defaults = UserDefaults.standard
        inputs.selector = defaults.string(forKey: Preference.selector) ?? ""
        inputs.ehlo = defaults.string(forKey: Preference.ehlo) ?? Preference.defaultEHLO
        self.inputs = inputs
    }

    var current: Tool { tool ?? .domain }
    var outcome: Outcome { outcomes[current] ?? Outcome() }
    var isLibrary: Bool { current == .history || current == .profiles }
    var canRun: Bool { running == nil && inputs.arguments(for: current) != nil }
    var enginePath: String { UserDefaults.standard.string(forKey: Preference.enginePath) ?? "" }

    func choose(_ slot: Inputs.FileSlot) {
        fileSlot = slot
        choosingFile = true
    }
    func use(_ url: URL, for slot: Inputs.FileSlot) {
        switch slot {
        case .message: inputs.file = url
        case .after: inputs.after = url
        case .report: inputs.report = url
        }
    }

    /// The primary action. Sending mail and probing a server always ask first.
    func start() {
        guard canRun else { return }
        if current == .send || current == .probe { confirmingSend = true } else { perform() }
    }
    func perform(dryRun: Bool = false) {
        guard let arguments = inputs.arguments(for: current, dryRun: dryRun) else { return }
        run(arguments, for: current, password: current == .send && inputs.usesPassword && !dryRun ? inputs.password : nil)
    }
    func run(profile: Profile) { run(["check", "--profile", profile.name], for: .profiles) }

    private func run(_ arguments: [String], for tool: Tool, password: String? = nil) {
        guard running == nil else { return }
        let defaults = UserDefaults.standard
        let timeout = defaults.object(forKey: Preference.timeout) as? Int ?? Preference.defaultTimeout
        var arguments = arguments
        if timeout != Preference.defaultTimeout { arguments += ["--timeout", String(timeout)] }
        let command = Engine.commandLine(arguments)
        if defaults.bool(forKey: Preference.saveHistory) { arguments.append("--save") }
        running = tool
        outcomes[tool] = Outcome(command: command)
        let path = enginePath
        task = Task {
            do {
                outcomes[tool]?.session = try await Engine.run(arguments, override: path, password: password)
            } catch is CancellationError {
                outcomes[tool]?.error = tool == .send
                    ? "Canceled. A message the server already accepted can’t be recalled."
                    : "Canceled."
            } catch {
                outcomes[tool]?.error = error.localizedDescription
            }
            running = nil
            task = nil
        }
    }
    func cancel() { task?.cancel() }

    // MARK: Library

    /// Runs a local engine command and returns its single finding's evidence.
    private func local(_ arguments: [String]) async -> JSONValue? {
        do {
            let session = try await Engine.run(arguments, override: enginePath)
            if let failure = session.findings.first(where: { $0.status == .error }) { throw EngineError(failure.summary) }
            return session.findings.first?.evidence
        } catch {
            libraryError = error.localizedDescription
            return nil
        }
    }
    func loadHistory() async {
        defer { loaded.insert(.history) }
        guard let evidence = await local(["history", "list"]) else { return }
        do { sessions = try evidence["sessions"].decoded(as: [Session].self) } catch { libraryError = error.localizedDescription }
    }
    func loadProfiles() async {
        defer { loaded.insert(.profiles) }
        guard let evidence = await local(["profile", "list"]) else { return }
        do { profiles = try evidence["profiles"].decoded(as: [Profile].self).sorted { $0.name < $1.name } } catch { libraryError = error.localizedDescription }
    }
    func delete(_ ids: Set<Session.ID>) async {
        for id in ids { guard await local(["history", "delete", id]) != nil else { break } }
        await loadHistory()
    }
    func importProfile(_ url: URL) async {
        if await local(["profile", "import", url.path]) != nil { await loadProfiles() }
    }
    func export(_ id: Session.ID, format: String, to url: URL) async {
        _ = await local(["report", id, "--format", format, "--output", url.path])
    }

    // MARK: Keychain

    private var account: String { inputs.host + "/" + inputs.username }
    func savePassword() { keychain { try Keychain.save(account: account, password: inputs.password) } }
    func loadPassword() { keychain { inputs.password = try Keychain.load(account: account) } }
    func removePassword() { keychain { try Keychain.delete(account: account); inputs.password = "" } }
    private func keychain(_ action: () throws -> Void) {
        do { try action() } catch { libraryError = error.localizedDescription }
    }
}
