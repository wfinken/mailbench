import SwiftUI
import UniformTypeIdentifiers

struct WorkspaceView: View {
    @StateObject private var workspace = Workspace()

    var body: some View {
        NavigationSplitView {
            List(selection: $workspace.tool) {
                ForEach(Tool.groups, id: \.title) { group in
                    Section(group.title) {
                        ForEach(group.tools) { tool in
                            HStack(spacing: 9) {
                                Badge(symbol: tool.symbol, tint: tool.tint)
                                Text(tool.title)
                            }
                            .padding(.vertical, 1)
                            .tag(tool)
                        }
                    }
                }
            }
            .scrollIndicators(.never)
            .safeAreaInset(edge: .bottom) {
                SettingsLink {
                    HStack(spacing: 9) {
                        Badge(symbol: "gearshape.fill", tint: .badgeGray)
                        Text("Settings")
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .padding(.horizontal, 18).padding(.vertical, 12)
                // The list is long enough to scroll beneath this row.
                .background(.bar)
                .overlay(alignment: .top) { Divider() }
            }
            .navigationSplitViewColumnWidth(min: 215, ideal: 225, max: 280)
        } detail: {
            detail
                .navigationTitle(workspace.current.title)
                .frame(minWidth: 480, minHeight: 440)
        }
        .focusedSceneObject(workspace)
        .environmentObject(workspace)
        .alert("Couldn’t Complete the Request", isPresented: presenting($workspace.libraryError)) {
            Button("OK") {}
        } message: {
            Text(workspace.libraryError ?? "")
        }
    }
    @ViewBuilder private var detail: some View {
        switch workspace.current {
        case .history: HistoryView()
        case .profiles: ProfilesView()
        default: ToolView(tool: workspace.current).id(workspace.current)
        }
    }
}

func presenting<T>(_ value: Binding<T?>) -> Binding<Bool> {
    Binding(get: { value.wrappedValue != nil }, set: { if !$0 { value.wrappedValue = nil } })
}

/// Input and results for a single diagnostic.
struct ToolView: View {
    private enum Pane: String, CaseIterable, Identifiable {
        case results = "Results", transcript = "Transcript", json = "JSON"
        var id: Self { self }
    }
    @EnvironmentObject private var workspace: Workspace
    let tool: Tool
    @FocusState private var focused: Bool
    @State private var pane = Pane.results
    @State private var selected = 0
    @State private var inspecting = true
    @State private var dropping = false

    private var inputs: Binding<Inputs> { $workspace.inputs }
    private var isRunning: Bool { workspace.running == tool }
    private var session: Session? { workspace.outcome.session }
    private var hasInspector: Bool { (session?.findings.count ?? 0) > 1 }
    private var usesFile: Bool { workspace.inputs.usesFile(tool) }
    private var slot: Inputs.FileSlot { tool == .reports ? .report : .message }
    private var chosen: URL? { tool == .reports ? workspace.inputs.report : workspace.inputs.file }

    var body: some View {
        ScrollViewReader { proxy in
            page.onChange(of: session?.id) {
                // The compose form is tall enough to push its results out of view.
                guard tool == .send, session != nil else { return }
                Task { withAnimation { proxy.scrollTo("results", anchor: .top) } }
            }
        }
    }
    private var page: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Metrics.gap) {
                targetBar
                if tool == .dkim || tool == .dmarc {
                    Picker("Check", selection: inputs.source) {
                        Text("Published Record").tag(Inputs.Source.dns)
                        Text("Received Message").tag(Inputs.Source.message)
                    }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                }
                options
                if tool == .listen && isRunning {
                    Panel("Waiting for Mail", symbol: "antenna.radiowaves.left.and.right", tint: .teal) {
                        Text("Send a message to 127.0.0.1 port \(workspace.inputs.port) without encryption. This stops after one message or five minutes.").textSelection(.enabled)
                    }
                }
                if let error = workspace.outcome.error {
                    Panel("Couldn’t Finish", symbol: "exclamationmark.triangle.fill", tint: .red) { Text(error).textSelection(.enabled) }
                }
                if let session { results(session) }
            }
            .padding(20)
            .frame(maxWidth: 1000, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { commandBar }
        .navigationSubtitle(isRunning ? (tool == .listen ? "Waiting for mail…" : "Running…") : session?.tally ?? tool.explanation)
        .toolbar { toolbar }
        .inspector(isPresented: Binding(get: { hasInspector && inspecting }, set: { inspecting = $0 })) {
            ScrollView {
                if let session, session.findings.indices.contains(selected) {
                    FindingDetail(finding: session.findings[selected]).padding(16)
                }
            }
            .inspectorColumnWidth(min: 300, ideal: 340, max: 460)
        }
        .onSubmit { if tool != .send { workspace.start() } }
        .onAppear {
            focused = true
            selected = session?.focus ?? 0
        }
        .onChange(of: session?.id) {
            selected = session?.focus ?? 0
            if pane == .transcript && session?.transcript.isEmpty ?? true { pane = .results }
        }
        .onChange(of: workspace.focusRequests) { focused = true }
        .dropDestination(for: URL.self) { urls, _ in
            guard usesFile, let url = urls.first(where: \.isFileURL) else { return false }
            // With two files to fill, a drop goes to the first empty one, and two at once fill both.
            let files = urls.filter(\.isFileURL)
            if tool == .compare {
                if files.count > 1 { workspace.inputs.after = files[1] }
                else if workspace.inputs.file != nil { workspace.inputs.after = url; return true }
            }
            workspace.use(url, for: slot)
            return true
        } isTargeted: { dropping = $0 && usesFile }
        .fileImporter(isPresented: $workspace.choosingFile, allowedContentTypes: [.emailMessage, .plainText, .data]) { result in
            if case .success(let url) = result { workspace.use(url, for: workspace.fileSlot) }
        }
        .confirmationDialog(tool == .probe ? "Are you allowed to test this server?" : "Send this test message?", isPresented: $workspace.confirmingSend) {
            Button(tool == .probe ? "Yes, Run the Checks" : "Send") { workspace.perform() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(tool == .probe ? "These checks can look like an attack to \(workspace.inputs.host). Only continue if you run it or have permission." : "One message will be sent to \(workspace.inputs.recipient) through \(workspace.inputs.host).")
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            if tool == .send {
                Button("Preview", systemImage: "eye") { workspace.perform(dryRun: true) }
                    .help("Build the message without sending it").disabled(!workspace.canRun)
            }
            if isRunning {
                Button("Stop", systemImage: "stop.fill") { workspace.cancel() }.help("Stop the running test")
            } else {
                Button(tool == .send ? "Send" : "Run", systemImage: tool == .send ? "paperplane.fill" : "play.fill") { workspace.start() }
                    .help(tool == .send ? "Send the message (⌘R)" : "Run this test (⌘R)").disabled(!workspace.canRun)
            }
            if hasInspector {
                Button("Inspector", systemImage: "sidebar.right") { inspecting.toggle() }.help("Show or hide details")
            }
        }
    }

    // MARK: Target

    private var targetBar: some View {
        HStack(spacing: 10) {
            Image(systemName: usesFile ? "envelope" : [.send, .smtp, .tls, .listen, .probe].contains(tool) ? "server.rack" : "globe")
                .foregroundStyle(.secondary).frame(width: 18)
            if usesFile {
                Button { workspace.choose(slot) } label: {
                    Text(chosen?.lastPathComponent ?? (tool == .reports ? "Choose or drop a report" : tool == .compare ? "Choose or drop the message as sent" : "Choose or drop an .eml or .msg file"))
                        .foregroundStyle(chosen == nil ? .secondary : .primary)
                        .lineLimit(1).truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            } else {
                targetField.textFieldStyle(.plain).focused($focused)
            }
            if isRunning {
                ProgressView().controlSize(.small)
            } else {
                Text(usesFile ? "⌘ O" : "⌘ L").font(.caption.monospaced()).foregroundStyle(.secondary)
                    .padding(.horizontal, 6).padding(.vertical, 3)
                    .background(.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 5))
                    .accessibilityHidden(true)
            }
        }
        .font(.title3.monospaced())
        .padding(.horizontal, 13).padding(.vertical, 11)
        .panel(highlight: dropping ? .accentColor : nil)
    }
    @ViewBuilder private var targetField: some View {
        switch tool {
        case .reputation: TextField("IP address or domain", text: inputs.lookup, prompt: Text("192.0.2.20 or example.com"))
        case .bounce: TextField("Error", text: inputs.failure, prompt: Text("550 5.7.26 …"))
        case .listen: TextField("Port", text: inputs.port, prompt: Text("2525"))
        case .smtp, .tls, .send, .probe: TextField("Server", text: inputs.host, prompt: Text("mail.example.com:25"))
        case .ptr: TextField("IP address", text: inputs.ip, prompt: Text("192.0.2.20"))
        default: TextField("Domain", text: inputs.domain, prompt: Text("example.com"))
        }
    }

    // MARK: Options

    @ViewBuilder private var options: some View {
        switch tool {
        case .domain:
            OptionGroup {
                selectorRow
                ipRow
                OptionRow("SMTP server") { TextField("SMTP server", text: inputs.host, prompt: Text("optional")) }
            }
        case .dns:
            OptionGroup {
                OptionRow("Record type") {
                    Picker("Record type", selection: inputs.recordType) { ForEach(Inputs.recordTypes, id: \.self) { Text($0) } }
                }
                OptionRow("Resolver") { TextField("Resolver", text: inputs.resolver, prompt: Text("system")) }
                OptionRow("Use TCP") { Toggle("Use TCP", isOn: inputs.tcp) }
            }
        case .spf:
            OptionGroup { ipRow }
        case .dkim:
            if !usesFile { OptionGroup { selectorRow } }
        case .dmarc:
            if usesFile { OptionGroup { envelopeRows } }
        case .smtp, .tls:
            OptionGroup {
                securityRow
                ehloRow
            }
        case .send:
            sendOptions
        case .message:
            OptionGroup {
                if !workspace.inputs.authenticate {
                    OptionRow("Look up DKIM keys") { Toggle("Look up DKIM keys", isOn: inputs.checkKeys) }
                }
                OptionRow("Authenticate sender") { Toggle("Authenticate sender", isOn: inputs.authenticate) }
                if workspace.inputs.authenticate { envelopeRows }
            }
        case .mx:
            OptionGroup {
                OptionRow("Connect to servers") { Toggle("Connect to servers", isOn: inputs.connect) }
                    .help("Tests every mail server over IPv4 and IPv6. No message is sent.")
            }
        case .reputation:
            OptionGroup {
                OptionRow("Resolver") { TextField("Resolver", text: inputs.resolver, prompt: Text("system")) }
                    .help("Many blocklists refuse public DNS services. Use your provider’s or your own.")
            }
        case .compare:
            OptionGroup {
                OptionRow("Received copy") {
                    Button { workspace.choose(.after) } label: {
                        Text(workspace.inputs.after?.lastPathComponent ?? "choose or drop").lineLimit(1).truncationMode(.middle)
                            .foregroundStyle(workspace.inputs.after == nil ? .secondary : .primary)
                            .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        case .listen:
            OptionGroup {
                OptionRow("Behavior") {
                    Picker("Behavior", selection: inputs.behavior) { ForEach(Inputs.Behavior.allCases) { Text($0.title).tag($0) } }
                }
                OptionRow("Offer sign-in") { Toggle("Offer sign-in", isOn: inputs.signIn) }
                    .help("Accepts any password and never records it.")
            }
        case .probe:
            OptionGroup {
                OptionRow("Its mail domain") { TextField("Its mail domain", text: inputs.domain, prompt: Text("optional")) }
                OptionRow("Test mailbox") { TextField("Test mailbox", text: inputs.mailbox, prompt: Text("optional, for the smuggling check")) }
                OptionRow("Outside address") { TextField("Outside address", text: inputs.relayTo, prompt: Text(verbatim: "probe@example.net")) }
                securityRow
                ehloRow
            }
        case .records:
            OptionGroup {
                OptionRow("Sending IPs") { TextField("Sending IPs", text: inputs.senders, prompt: Text("192.0.2.1, 198.51.100.0/24")) }
                OptionRow("Mail services") { TextField("Mail services", text: inputs.services, prompt: Text("_spf.google.com")) }
                OptionRow("MX servers send") { Toggle("MX servers send", isOn: inputs.usesMX) }
                OptionRow("DMARC policy") {
                    Picker("DMARC policy", selection: inputs.policy) {
                        Text("Watch Only").tag("none")
                        Text("Send to Spam").tag("quarantine")
                        Text("Reject").tag("reject")
                    }
                }
                OptionRow("Send reports to") { TextField("Send reports to", text: inputs.reportTo, prompt: Text("optional")) }
                OptionRow("MTA-STS servers") { TextField("MTA-STS servers", text: inputs.policyHosts, prompt: Text("optional, mx.example.com")) }
            }
        case .ptr, .policies, .reports, .bounce, .scrub, .history, .profiles:
            EmptyView()
        }
    }
    @ViewBuilder private var sendOptions: some View {
        OptionGroup {
            OptionRow("From") { TextField("From", text: inputs.sender, prompt: Text(verbatim: "sender@example.com")) }
            OptionRow("To") { TextField("To", text: inputs.recipient, prompt: Text(verbatim: "recipient@example.com")) }
            OptionRow("Subject") { TextField("Subject", text: inputs.subject) }
            TextEditor(text: inputs.body)
                .font(.body.monospaced()).scrollContentBackground(.hidden).scrollIndicators(.never)
                .frame(height: 96).padding(.horizontal, 9).padding(.vertical, 9)
                .accessibilityLabel("Message")
        }
        OptionGroup {
            securityRow
            ehloRow
            OptionRow("Send with Swaks") { Toggle("Send with Swaks", isOn: inputs.swaks) }
            if !workspace.inputs.swaks {
                OptionRow("Format") {
                    Picker("Format", selection: inputs.html) {
                        Text("Plain Text").tag(false)
                        Text("HTML").tag(true)
                    }
                }
            }
        }
        if !workspace.inputs.swaks {
            OptionGroup {
                OptionRow("User name") { TextField("User name", text: inputs.username, prompt: Text("optional")) }
                OptionRow("Password") {
                    HStack {
                        SecureField("Password", text: inputs.password, prompt: Text("optional"))
                        Menu("Keychain", systemImage: "key") {
                            Button("Use Saved Password") { workspace.loadPassword() }
                            Button("Save Password") { workspace.savePassword() }.disabled(workspace.inputs.password.isEmpty)
                            Divider()
                            Button("Remove Saved Password", role: .destructive) { workspace.removePassword() }
                        }
                        .labelStyle(.iconOnly).menuStyle(.borderlessButton).fixedSize()
                        .help("Passwords saved in your Keychain")
                    }
                }
                .disabled(!workspace.inputs.usesPassword)
            }
        }
    }
    private var selectorRow: some View {
        OptionRow("DKIM selector") { TextField("DKIM selector", text: inputs.selector, prompt: Text(tool == .dkim ? "empty tries common names" : "optional")) }
    }
    private var ipRow: some View {
        OptionRow("Sending IP") { TextField("Sending IP", text: inputs.ip, prompt: Text(usesFile ? "required" : "optional")) }
    }
    private var ehloRow: some View {
        OptionRow("EHLO name") { TextField("EHLO name", text: inputs.ehlo, prompt: Text(Preference.defaultEHLO)) }
    }
    private var securityRow: some View {
        OptionRow("Security") {
            Picker("Security", selection: inputs.tls) { ForEach(Inputs.TLS.allCases) { Text($0.title).tag($0) } }
        }
        .help("Automatic uses implicit TLS on port 465 and requires STARTTLS on other ports.")
    }
    @ViewBuilder private var envelopeRows: some View {
        ipRow
        OptionRow("Envelope sender") { TextField("Envelope sender", text: inputs.sender, prompt: Text("required")) }
        ehloRow
    }

    // MARK: Results

    @ViewBuilder private func results(_ session: Session) -> some View {
        HStack {
            Picker("View", selection: $pane) {
                ForEach(Pane.allCases.filter { $0 != .transcript || !session.transcript.isEmpty }) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            Spacer()
            if pane == .json {
                Button("Copy", systemImage: "square.on.square") { copyToPasteboard(session.json) }.help("Copy the results as JSON")
            } else {
                Text(session.date, format: .dateTime.hour().minute().second()).font(.callout.monospaced()).foregroundStyle(.secondary)
            }
        }
        .padding(.top, 6)
        .id("results")
        switch pane {
        case .results:
            if session.findings.count > 1 {
                FindingGrid(session: session, selected: Binding(get: { selected }, set: { selected = $0; inspecting = true }))
            } else if let finding = session.findings.first {
                FindingDetail(finding: finding)
            }
        case .transcript:
            TranscriptPanel(events: session.transcript)
        case .json:
            CodeText(session.json).padding(14).panel()
        }
    }

    /// The equivalent command, kept current as the fields change.
    private var commandBar: some View {
        let command = workspace.inputs.arguments(for: tool).map(Engine.commandLine) ?? ""
        return HStack(spacing: 8) {
            Text("$").foregroundStyle(.tertiary)
            Text(command.isEmpty ? "mailbench" : command).foregroundStyle(.secondary)
                .lineLimit(1).truncationMode(.tail).textSelection(.enabled)
            Spacer(minLength: 8)
            Button("Copy Command", systemImage: "square.on.square") { copyToPasteboard(command) }
                .labelStyle(.iconOnly).buttonStyle(.borderless).disabled(command.isEmpty).help("Copy the equivalent command")
        }
        .font(.callout.monospaced())
        .padding(.horizontal, 20).padding(.vertical, 9)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }
}

/// Settings-style rows in one panel, separated by hairlines.
struct OptionGroup<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 0) { content }
            // The last row's hairline falls outside the clipped panel.
            .padding(.bottom, -1)
            .clipShape(RoundedRectangle(cornerRadius: Metrics.radius, style: .continuous))
            .panel()
    }
}
struct OptionRow<Content: View>: View {
    let title: String
    let content: Content
    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }
    var body: some View {
        HStack(spacing: 14) {
            Text(title).frame(width: 140, alignment: .leading).accessibilityHidden(true)
            content
                .textFieldStyle(.plain).toggleStyle(.switch).pickerStyle(.menu).labelsHidden().controlSize(.small)
                .font(.body.monospaced())
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 14).frame(minHeight: 36)
        .overlay(alignment: .bottom) { Divider().padding(.leading, 14) }
    }
}
