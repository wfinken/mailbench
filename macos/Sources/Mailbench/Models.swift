import Foundation

struct Session: Codable, Identifiable {
    let schema_version: Int
    let id: String
    let timestamp: String
    let target: String
    let findings: [Finding]

    var date: Date {
        // The engine writes microseconds, which ISO8601DateFormatter does not reliably accept.
        let whole = timestamp.replacingOccurrences(of: #"\.\d+"#, with: "", options: .regularExpression)
        return ISO8601DateFormatter().date(from: whole) ?? .distantPast
    }
    var worst: Status { findings.map(\.status).max { $0.severity < $1.severity } ?? .info }
    var tally: String {
        let order: [Status] = [.error, .fail, .warn, .pass]
        let parts = order.compactMap { status -> String? in
            let count = findings.filter { $0.status == status }.count
            return count == 0 ? nil : status.counted(count)
        }
        return parts.isEmpty ? "Completed" : parts.joined(separator: ", ")
    }
    var json: String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? encoder.encode(self)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    }
}

enum Status: String, Codable {
    case pass = "PASS", warn = "WARN", fail = "FAIL", skip = "SKIP", info = "INFO", error = "ERROR"

    var title: String {
        switch self {
        case .pass: return "Passed"
        case .warn: return "Warning"
        case .fail: return "Failed"
        case .skip: return "Skipped"
        case .info: return "Information"
        case .error: return "Error"
        }
    }
    var symbol: String {
        switch self {
        case .pass: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.circle.fill"
        case .error: return "exclamationmark.octagon.fill"
        case .skip: return "minus.circle"
        case .info: return "info.circle.fill"
        }
    }
    var severity: Int {
        switch self {
        case .skip: return 0
        case .info: return 1
        case .pass: return 2
        case .warn: return 3
        case .fail: return 4
        case .error: return 5
        }
    }
    func counted(_ count: Int) -> String {
        switch self {
        case .pass: return "\(count) passed"
        case .fail: return "\(count) failed"
        case .warn: return count == 1 ? "1 warning" : "\(count) warnings"
        case .error: return count == 1 ? "1 error" : "\(count) errors"
        case .skip: return "\(count) skipped"
        case .info: return "\(count) informational"
        }
    }
}

struct Finding: Codable {
    let test: String
    let target: String
    let status: Status
    let summary: String
    let evidence: JSONValue
    let next_steps: [String]
    let duration_ms: Int

    var title: String {
        // Newer tests name themselves, so the app needs no list of them.
        if !evidence["title"].text.isEmpty { return evidence["title"].text }
        switch test {
        case "mx": return "MX Records"
        case "ptr": return "Reverse DNS"
        case "dns": return "DNS Lookup"
        case "spf.dns": return "SPF Record"
        case "spf": return "SPF Authorization"
        case "dkim.dns": return "DKIM Key"
        case "dkim.verify": return "DKIM Signature"
        case "dmarc.dns": return "DMARC Policy"
        case "dmarc.evaluate": return "DMARC Alignment"
        case "smtp": return "SMTP Session"
        case "message": return "Message"
        case "message.build": return "Message Preview"
        case "swaks", "swaks.command": return "Swaks"
        case "delivery": return "Delivery"
        case "configuration": return "Configuration"
        case "doctor.platform": return "Platform"
        case "doctor.dns": return "System Resolver"
        case "doctor.dependency": return target
        default: return test
        }
    }
}

indirect enum JSONValue: Codable, Equatable {
    case object([String: JSONValue]), array([JSONValue]), string(String), number(Double), bool(Bool), null

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Double.self) { self = .number(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }
    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .number(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }
    subscript(key: String) -> JSONValue {
        if case .object(let v) = self { return v[key] ?? .null }
        return .null
    }
    /// Scalar text for display; empty for containers and null.
    var text: String {
        switch self {
        case .string(let v): return v
        case .number(let v): return v.formatted(.number.grouping(.never))
        case .bool(let v): return v ? "Yes" : "No"
        default: return ""
        }
    }
    var isTrue: Bool { self == .bool(true) }
    var items: [JSONValue] {
        if case .array(let v) = self { return v }
        return []
    }
    var fields: [(key: String, value: JSONValue)] {
        if case .object(let v) = self { return v.sorted { $0.key < $1.key }.map { ($0.key, $0.value) } }
        return []
    }
    var pretty: String {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? e.encode(self)).flatMap { String(data: $0, encoding: .utf8) } ?? "null"
    }
    func decoded<T: Decodable>(as type: T.Type) throws -> T {
        try JSONDecoder().decode(type, from: JSONEncoder().encode(self))
    }
}

struct Profile: Decodable, Identifiable {
    struct Server: Decodable { let host: String; let port: Int }
    var id: String { name }
    let name: String
    let domain: String
    let smtp: Server
    let tags: [String]
    var server: String { "\(smtp.host):\(smtp.port)" }
}

enum Tool: String, CaseIterable, Identifiable {
    case domain, send, smtp, tls, spf, dkim, dmarc, dns, mx, ptr, message, history, profiles
    case policies, reputation, reports, compare, bounce, scrub, listen, probe, records
    var id: Self { self }

    static let groups: [(title: String, tools: [Tool])] = [
        ("Diagnose", [.domain, .policies, .reputation, .reports]),
        ("Messages", [.message, .compare, .bounce, .scrub]),
        ("Mail Server", [.smtp, .tls, .send, .listen, .probe]),
        ("Authentication", [.spf, .dkim, .dmarc, .records]),
        ("DNS", [.dns, .mx, .ptr]),
        ("Library", [.history, .profiles]),
    ]
    /// Command-1 to Command-9 stay on these tools as the sidebar grows.
    static let shortcuts: [Tool] = [.domain, .message, .smtp, .tls, .send, .spf, .dkim, .dmarc, .dns]
    var title: String {
        switch self {
        case .policies: return "Domain Policies"
        case .reputation: return "Reputation"
        case .reports: return "Report Reader"
        case .compare: return "Compare Messages"
        case .bounce: return "Bounce Explainer"
        case .scrub: return "Share-Safe Copy"
        case .listen: return "Test Server"
        case .probe: return "Security Probe"
        case .records: return "Record Builder"
        case .domain: return "Domain Check"
        case .send: return "Send Test Message"
        case .smtp: return "SMTP Session"
        case .tls: return "TLS Certificate"
        case .spf: return "SPF"
        case .dkim: return "DKIM"
        case .dmarc: return "DMARC"
        case .dns: return "DNS Lookup"
        case .mx: return "MX Records"
        case .ptr: return "Reverse DNS"
        case .message: return "Message Inspector"
        case .history: return "History"
        case .profiles: return "Profiles"
        }
    }
    var symbol: String {
        switch self {
        case .policies: return "building.columns"
        case .reputation: return "hand.thumbsup"
        case .reports: return "chart.bar.doc.horizontal"
        case .compare: return "arrow.left.arrow.right"
        case .bounce: return "arrow.uturn.left.circle"
        case .scrub: return "eye.slash"
        case .listen: return "antenna.radiowaves.left.and.right"
        case .probe: return "ladybug"
        case .records: return "hammer"
        case .domain: return "checklist"
        case .send: return "paperplane"
        case .smtp: return "server.rack"
        case .tls: return "lock"
        case .spf: return "checkmark.shield"
        case .dkim: return "signature"
        case .dmarc: return "shield.lefthalf.filled"
        case .dns: return "magnifyingglass"
        case .mx: return "tray.and.arrow.down"
        case .ptr: return "arrow.uturn.backward"
        case .message: return "envelope.open"
        case .history: return "clock"
        case .profiles: return "person.text.rectangle"
        }
    }
    var explanation: String {
        switch self {
        case .policies: return "Checks MTA-STS, TLS reporting, DANE, BIMI and mail app setup."
        case .reputation: return "Checks blocklists, ownership and domain age. Those services see what you look up."
        case .reports: return "Reads DMARC and TLS reports: XML, JSON, zip, gzip, or the email they came in."
        case .compare: return "Shows what a gateway or mailing list changed between two copies of a message."
        case .bounce: return "Paste an error or bounce text. For a bounce saved as .eml, use the Message Inspector."
        case .scrub: return "Replaces names, addresses, hosts and content so you can share a message’s structure."
        case .listen: return "Receives one message on this Mac, then inspects it. Nothing is delivered."
        case .probe: return "Checks a server you run for open relay and known SMTP attacks."
        case .records: return "Writes records to paste into your DNS. Mailbench never changes DNS itself."
        case .domain: return "Checks MX, SPF, DKIM and DMARC together. Nothing is sent."
        case .send: return "Sends one message to the recipient. A message the server accepts can’t be recalled."
        case .smtp: return "Connects, negotiates TLS and lists the server’s capabilities. No message is sent."
        case .tls: return "Connects and verifies the server’s certificate and hostname."
        case .spf: return "Add a sending IP address to test whether it’s authorized to send for this domain."
        case .dkim: return "Checks the public key a domain publishes, or the signatures on a message you received."
        case .dmarc: return "Checks the policy a domain publishes, or evaluates a message you received."
        case .dns: return "Leave the resolver empty to use this Mac’s DNS settings."
        case .mx: return "Lists the servers that receive email for a domain, in order of preference."
        case .ptr: return "Finds the hostname for an IP address and confirms that it resolves back."
        case .message: return "Explains the route, signatures and warning signs. The message stays on this Mac."
        case .history, .profiles: return ""
        }
    }
}
