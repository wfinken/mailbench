import SwiftUI

/// One finding as a selectable card.
struct FindingCard: View {
    let finding: Finding
    let selected: Bool
    var body: some View {
        HStack(spacing: 11) {
            Badge(symbol: finding.symbol, tint: finding.status == .skip ? .badgeGray : finding.tint, size: 32)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(finding.title).fontWeight(.semibold).lineLimit(1)
                    Image(systemName: finding.status.symbol).font(.caption).foregroundStyle(finding.status.color)
                }
                Text(finding.summary).font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(10)
        .panel(highlight: selected ? .accentColor : nil)
        .contentShape(Rectangle())
        .help(finding.summary)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(finding.title), \(finding.status.title), \(finding.summary)")
    }
}

struct FindingGrid: View {
    let session: Session
    @Binding var selected: Int
    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 10)], spacing: 10) {
            ForEach(Array(session.findings.enumerated()), id: \.offset) { index, finding in
                Button { selected = index } label: { FindingCard(finding: finding, selected: selected == index) }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(selected == index ? .isSelected : [])
            }
        }
    }
}

extension Session {
    /// The finding to open first: the most serious problem, or simply the first.
    var focus: Int {
        guard let index = findings.indices.max(by: { findings[$0].status.severity < findings[$1].status.severity }),
              findings[index].status.severity > Status.pass.severity else { return 0 }
        return findings.firstIndex { $0.status == findings[index].status } ?? index
    }
    var transcript: [JSONValue] {
        findings.lazy.map { $0.evidence["transcript"].items }.first { !$0.isEmpty } ?? []
    }
}

/// A whole session in one column, for screens without an inspector.
struct SessionColumn: View {
    let session: Session
    @State private var selected: Int
    init(session: Session) {
        self.session = session
        _selected = State(initialValue: session.focus)
    }
    var body: some View {
        VStack(alignment: .leading, spacing: Metrics.gap) {
            if session.findings.count > 1 { FindingGrid(session: session, selected: $selected) }
            if session.findings.indices.contains(selected) { FindingDetail(finding: session.findings[selected]) }
            if !session.transcript.isEmpty { TranscriptPanel(events: session.transcript) }
        }
    }
}

/// Everything known about one finding, as a stack of panels.
struct FindingDetail: View {
    let finding: Finding
    private var evidence: JSONValue { finding.evidence }

    var body: some View {
        VStack(alignment: .leading, spacing: Metrics.gap) {
            HStack(spacing: 11) {
                Badge(symbol: finding.symbol, tint: finding.tint, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(finding.title).font(.title3.weight(.semibold))
                    Text(finding.target).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
            }
            Panel(title: finding.status.title, symbol: finding.status.symbol, tint: finding.status.color) {
                Text(finding.summary).textSelection(.enabled)
                ForEach(finding.next_steps, id: \.self) { Text($0).foregroundStyle(.secondary).textSelection(.enabled) }
            } trailing: {
                if finding.duration_ms > 0 { Text("\(finding.duration_ms) ms").font(.callout.monospaced()).foregroundStyle(.secondary) }
            }
            if !recordText.isEmpty { Panel("Record", symbol: "text.alignleft", tint: .orange) { CodeText(recordText) } }
            if !records.isEmpty {
                Panel("Records", symbol: "list.bullet", tint: .orange) {
                    VStack(spacing: 0) {
                        ForEach(Array(records.enumerated()), id: \.offset) { index, record in
                            if index > 0 { Divider() }
                            RecordRow(tag: record.tag, value: record.value, detail: record.detail)
                        }
                    }
                }
            }
            if !rows.isEmpty {
                Panel("Findings", symbol: "list.bullet", tint: .orange) {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                            if index > 0 { Divider() }
                            RecordRow(tag: row["tag"].text, value: row["value"].text, detail: row["detail"].text)
                        }
                    }
                }
            }
            if !tags.isEmpty { Panel("Policy", symbol: "shield", tint: .purple) { FactRows(rows: tags) } }
            if evidence["tls"] != .null { CertificatePanel(tls: evidence["tls"]) }
            if !capabilities.isEmpty {
                Panel("Capabilities", symbol: "switch.2", tint: .teal) {
                    Flow {
                        ForEach(capabilities, id: \.self) { name in
                            Text(name).font(.caption.monospaced()).textSelection(.enabled)
                                .padding(.horizontal, 7).padding(.vertical, 4)
                                .background(.primary.opacity(0.07), in: RoundedRectangle(cornerRadius: 5))
                        }
                    }
                }
            }
            if !facts.isEmpty { Panel("Details", symbol: "info", tint: .blue) { FactRows(rows: facts) } }
            ForEach(["command", "message", "output"], id: \.self) { key in
                if !evidence[key].text.isEmpty {
                    Panel(key.capitalized, symbol: "chevron.left.forwardslash.chevron.right", tint: .gray) { CodeText(evidence[key].text) }
                }
            }
            if !evidence["headers"].items.isEmpty {
                Panel("Headers", symbol: "list.dash", tint: .gray) {
                    FactRows(rows: evidence["headers"].items.map { ($0["name"].text, $0["value"].text) })
                }
            }
        }
    }

    private var rows: [JSONValue] { evidence["rows"].items }
    private var recordText: String {
        if !evidence["record"].text.isEmpty { return evidence["record"].text }
        return evidence["records"].items.map(\.text).filter { !$0.isEmpty }.joined(separator: "\n")
    }
    private var records: [(tag: String, value: String, detail: String)] {
        let items = evidence["records"].items
        func addresses(_ item: JSONValue) -> String { item["addresses"].items.map(\.text).joined(separator: ", ") }
        switch finding.test {
        case "mx": return items.map { ($0["preference"].text, $0["host"].text, addresses($0)) }
        case "ptr": return items.map { ($0["matches"].isTrue ? "match" : "differs", $0["hostname"].text, addresses($0)) }
        case "dns": return items.map { ($0["type"].text, $0["value"].text, "TTL \($0["ttl"].text)") }
        default: return []
        }
    }
    private var tags: [(label: String, value: String)] {
        let names = ["p": "Policy", "sp": "Subdomains", "adkim": "DKIM alignment", "aspf": "SPF alignment",
                     "pct": "Percentage", "rua": "Aggregate to", "ruf": "Failures to", "fo": "Failure options"]
        return evidence["tags"].fields.filter { $0.key != "v" }.map { tag in
            var value = tag.value.text
            if tag.key == "adkim" || tag.key == "aspf" { value = value == "s" ? "strict" : "relaxed" }
            if tag.key == "rua" || tag.key == "ruf" { value = value.replacingOccurrences(of: ",", with: "\n") }
            return (names[tag.key] ?? tag.key, value)
        }
    }
    private var capabilities: [String] {
        evidence["extensions"].items.dropFirst().map { String($0.text.dropFirst(4)) }
    }
    private var facts: [(label: String, value: String)] {
        let names = [
            ("answer", "DNS answer"), ("resolver", "Resolver"), ("policy_domain", "Published at"),
            ("key_type", "Key type"), ("key_bits", "Key size"), ("result", "Result"), ("ip", "Sending IP"),
            ("mail_from", "Envelope from"), ("from", "From"), ("to", "To"), ("subject", "Subject"),
            ("content_type", "Content type"), ("mime_parts", "MIME parts"), ("size_bytes", "Size"),
            ("dkim_alignment", "DKIM alignment"), ("spf_alignment", "SPF alignment"), ("trace_id", "Trace ID"),
        ]
        let named = evidence["facts"].items.map { (label: $0["label"].text, value: $0["value"].text) }
        return named + names.compactMap { key, title in
            var value = evidence[key].text
            if value.isEmpty { return nil }
            if key == "key_bits" { value += " bits" }
            if key == "size_bytes", let bytes = Int64(value) { value = bytes.formatted(.byteCount(style: .file)) }
            return (title, value)
        }
    }
}

struct RecordRow: View {
    let tag: String
    let value: String
    let detail: String
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(tag).font(.caption.monospaced().weight(.medium)).foregroundStyle(.orange).frame(minWidth: 34, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(value).font(.callout.monospaced())
                if !detail.isEmpty { Text(detail).font(.caption.monospaced()).foregroundStyle(.secondary) }
            }
            .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 7)
    }
}

struct CertificatePanel: View {
    let tls: JSONValue
    private var trusted: Bool { tls["verified"].isTrue }
    private var expiry: String {
        let raw = tls["not_after"].text
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "MMM d HH:mm:ss yyyy xxx"
        let date = formatter.date(from: raw.replacingOccurrences(of: "  ", with: " "))
        return date?.formatted(date: .abbreviated, time: .shortened) ?? raw
    }
    private var rows: [(label: String, value: String)] {
        [("Subject", tls["subject"].text), ("Issuer", tls["issuer"].text),
         ("DNS names", tls["dns_names"].items.map(\.text).joined(separator: "\n")),
         ("Expires", expiry), ("Remaining", tls["days_remaining"].text.isEmpty ? "" : tls["days_remaining"].text + " days")]
            .filter { !$0.1.isEmpty }
    }
    var body: some View {
        Panel(title: "Certificate", symbol: "lock.fill", tint: .green) {
            FactRows(rows: rows)
        } trailing: {
            Text(trusted ? "Trusted" : "Not verified").font(.callout.weight(.medium)).foregroundStyle(trusted ? .green : .orange)
        }
    }
}

struct TranscriptPanel: View {
    enum Filter: String, CaseIterable, Identifiable {
        case all = "All", client = "Client", server = "Server"
        var id: Self { self }
    }
    let events: [JSONValue]
    @State private var filter = Filter.all

    private var visible: [JSONValue] {
        events.filter { filter == .all || $0["direction"].text == filter.rawValue.lowercased() }
    }
    var body: some View {
        Panel(title: "Transcript", symbol: "terminal", tint: .gray) {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(visible.enumerated()), id: \.offset) { _, event in
                    let style = style(event["direction"].text)
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(event["elapsed_ms"].text).foregroundStyle(.tertiary).frame(width: 40, alignment: .trailing)
                        Text(style.mark).foregroundStyle(style.color).frame(width: 12).accessibilityLabel(event["direction"].text)
                        Text(event["text"].text).foregroundStyle(style.color == .secondary ? .primary : style.color)
                            .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .font(.callout.monospaced())
        } trailing: {
            Picker("Show", selection: $filter) { ForEach(Filter.allCases) { Text($0.rawValue).tag($0) } }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
        }
    }
    private func style(_ direction: String) -> (mark: String, color: Color) {
        switch direction {
        case "client": return ("›", .blue)
        case "server": return ("‹", .secondary)
        case "tls": return ("✓", .green)
        default: return ("·", .secondary)
        }
    }
}
