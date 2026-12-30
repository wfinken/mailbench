import SwiftUI
import UniformTypeIdentifiers

struct HistoryView: View {
    @EnvironmentObject private var workspace: Workspace
    @AppStorage(Preference.saveHistory) private var saveHistory = false
    @State private var selection: Set<Session.ID> = []
    @State private var search = ""
    @State private var deleting: Set<Session.ID>?

    private var rows: [Session] {
        workspace.sessions.filter { search.isEmpty || $0.target.localizedCaseInsensitiveContains(search) }
    }
    private var selected: Session? {
        selection.count == 1 ? workspace.sessions.first { $0.id == selection.first } : nil
    }
    var body: some View {
        Group {
            if workspace.sessions.isEmpty && workspace.loaded.contains(.history) {
                ContentUnavailableView {
                    Label("No Saved Tests", systemImage: "clock")
                } description: {
                    Text(saveHistory
                        ? "Tests you run will appear here."
                        : "Turn on history to keep results on this Mac. They can include server addresses and message headers.")
                } actions: {
                    if !saveHistory { Button("Turn On History") { saveHistory = true } }
                }
            } else {
                HStack(spacing: 0) {
                    list.frame(width: 270)
                    Divider()
                    if let selected {
                        ScrollView { SessionColumn(session: selected).id(selected.id).padding(20) }
                    } else {
                        ContentUnavailableView(selection.count > 1 ? "\(selection.count) Tests Selected" : "No Test Selected", systemImage: "clock",
                                               description: Text(selection.count > 1 ? "Select one test to view its results." : "Select a test to view its results."))
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationSubtitle(workspace.sessions.count == 1 ? "1 test" : "\(workspace.sessions.count) tests")
        .searchable(text: $search, prompt: "Filter targets")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Menu("Export", systemImage: "square.and.arrow.up") { if let selected { exportButtons(selected.id) } }
                    .disabled(selected == nil).help("Export the selected test")
                Button("Delete", systemImage: "trash") { deleting = selection }.disabled(selection.isEmpty).help("Delete the selected tests")
            }
        }
        .confirmationDialog(deleting?.count == 1 ? "Delete this test?" : "Delete \(deleting?.count ?? 0) tests?",
                            isPresented: presenting($deleting), presenting: deleting) { ids in
            Button("Delete", role: .destructive) {
                selection.subtract(ids)
                Task { await workspace.delete(ids) }
            }
        } message: { _ in
            Text("You can’t undo this action.")
        }
        .task {
            await workspace.loadHistory()
            if selection.isEmpty, let first = workspace.sessions.first { selection = [first.id] }
        }
    }
    private var list: some View {
        List(rows, selection: $selection) { session in
            HStack(spacing: 10) {
                Badge(symbol: session.findings.count > 1 ? Tool.domain.symbol : session.findings.first?.symbol ?? "envelope",
                      tint: session.findings.count > 1 ? .badgeBlue : session.findings.first?.tint ?? .badgeBlue, size: 26)
                VStack(alignment: .leading, spacing: 2) {
                    Text(session.target).lineLimit(1).truncationMode(.middle)
                    Text(session.date, format: .dateTime.month(.abbreviated).day().hour().minute()).font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
                Image(systemName: session.worst.symbol).foregroundStyle(session.worst.color).accessibilityLabel(session.tally)
            }
            .padding(.vertical, 3)
        }
        .scrollContentBackground(.hidden)
        .contextMenu(forSelectionType: Session.ID.self) { ids in
            if ids.count == 1, let id = ids.first { exportButtons(id) }
            if !ids.isEmpty { Button("Delete…", role: .destructive) { deleting = ids } }
        }
        .onDeleteCommand { if !selection.isEmpty { deleting = selection } }
    }
    @ViewBuilder private func exportButtons(_ id: Session.ID) -> some View {
        Button("Export as HTML…") { export(id, "html", .html) }
        Button("Export as Markdown…") { export(id, "markdown", UTType(filenameExtension: "md") ?? .plainText) }
        Button("Export as JSON…") { export(id, "json", .json) }
    }
    private func export(_ id: Session.ID, _ format: String, _ type: UTType) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [type]
        panel.nameFieldStringValue = "Mailbench Report"
        panel.message = "Reports include raw evidence. Review them before sharing."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await workspace.export(id, format: format, to: url) }
    }
}

struct ProfilesView: View {
    @EnvironmentObject private var workspace: Workspace
    @State private var selection: Profile.ID?
    @State private var importing = false

    private var selected: Profile? { workspace.profiles.first { $0.id == selection } }
    var body: some View {
        Group {
            if workspace.profiles.isEmpty && workspace.loaded.contains(.profiles) {
                ContentUnavailableView {
                    Label("No Profiles", systemImage: "person.text.rectangle")
                } description: {
                    Text("A profile stores a domain and its mail server settings in a TOML file.")
                } actions: {
                    Button("Import Profile…") { importing = true }
                }
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: Metrics.gap) {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 320), spacing: 10)], spacing: 10) {
                            ForEach(workspace.profiles) { profile in
                                Button { selection = profile.id } label: { card(profile) }.buttonStyle(.plain)
                                    .contextMenu { Button("Run") { run(profile) } }
                            }
                        }
                        if let error = workspace.outcome.error {
                            Panel("Couldn’t Finish", symbol: "exclamationmark.triangle.fill", tint: .red) { Text(error).textSelection(.enabled) }
                        }
                        if let session = workspace.outcome.session { SessionColumn(session: session).id(session.id).padding(.top, 8) }
                    }
                    .padding(20)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationSubtitle(workspace.running == .profiles ? "Running…" : workspace.outcome.session?.tally ?? "")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button("Import", systemImage: "plus") { importing = true }.help("Import a TOML profile")
                if workspace.running == .profiles {
                    Button("Stop", systemImage: "stop.fill") { workspace.cancel() }.help("Stop the running test")
                } else {
                    Button("Run", systemImage: "play.fill") { if let selected { run(selected) } }
                        .help("Check the selected profile").disabled(selected == nil || workspace.running != nil)
                }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [UTType(filenameExtension: "toml") ?? .plainText, .plainText]) { result in
            if case .success(let url) = result { Task { await workspace.importProfile(url) } }
        }
        .task {
            await workspace.loadProfiles()
            if selection == nil { selection = workspace.profiles.first?.id }
        }
    }
    private func run(_ profile: Profile) {
        selection = profile.id
        workspace.run(profile: profile)
    }
    private func card(_ profile: Profile) -> some View {
        HStack(spacing: 11) {
            Badge(symbol: "server.rack", tint: .badgeTeal, size: 32)
            VStack(alignment: .leading, spacing: 2) {
                Text(profile.name).fontWeight(.semibold)
                Text(profile.server).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(10)
        .panel(highlight: selection == profile.id ? .accentColor : nil)
        .contentShape(Rectangle())
        .help(profile.domain)
    }
}

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }
            EngineSettings().tabItem { Label("Engine", systemImage: "terminal") }
        }
        .frame(width: 520)
    }
}

private struct GeneralSettings: View {
    @AppStorage(Preference.appearance) private var appearance = Appearance.dark
    @AppStorage(Preference.saveHistory) private var saveHistory = false
    @AppStorage(Preference.timeout) private var timeout = Preference.defaultTimeout
    @AppStorage(Preference.ehlo) private var ehlo = Preference.defaultEHLO
    @AppStorage(Preference.selector) private var selector = ""
    var body: some View {
        Form {
            Section {
                Picker("Appearance", selection: $appearance) { ForEach(Appearance.allCases) { Text($0.rawValue.capitalized).tag($0) } }
            }
            Section {
                Toggle("Save tests to history", isOn: $saveHistory)
            } footer: {
                Text("History stays on this Mac. It can include server addresses and message headers.")
                    .font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            }
            Section {
                Stepper("Timeout: \(timeout) seconds", value: $timeout, in: 5...120, step: 5)
                TextField("EHLO name", text: $ehlo, prompt: Text(Preference.defaultEHLO))
                TextField("DKIM selector", text: $selector, prompt: Text("None"))
            } header: {
                Text("Defaults")
            } footer: {
                Text("Names apply to new windows.")
                    .font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .formStyle(.grouped)
        .fixedSize(horizontal: false, vertical: true)
    }
}

private struct EngineSettings: View {
    @AppStorage(Preference.enginePath) private var enginePath = ""
    @State private var choosing = false
    @State private var findings: [Finding] = []
    @State private var error: String?
    var body: some View {
        Form {
            Section {
                LabeledContent("Engine") {
                    Text(enginePath.isEmpty ? "Built In" : enginePath).lineLimit(1).truncationMode(.middle).help(Engine.executable(override: enginePath))
                }
                HStack {
                    Spacer()
                    Button("Use Built-In Engine") { enginePath = "" }.disabled(enginePath.isEmpty)
                    Button("Choose…") { choosing = true }
                }
            }
            Section("Components") {
                ForEach(Array(findings.enumerated()), id: \.offset) { _, finding in LabeledContent {
                        Text(finding.evidence["config"].text.isEmpty ? finding.summary : finding.evidence["config"].text)
                            .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    } label: {
                        Label { Text(finding.title) } icon: { Image(systemName: finding.status.symbol).foregroundStyle(finding.status.color) }
                    } }
                if let error { Text(error).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
        .frame(height: 380)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.unixExecutable, .item]) { result in
            if case .success(let url) = result { enginePath = url.path }
        }
        .task(id: enginePath) {
            do {
                findings = try await Engine.run(["doctor"], override: enginePath).findings
                error = nil
            } catch {
                findings = []
                self.error = error.localizedDescription
            }
        }
    }
}
