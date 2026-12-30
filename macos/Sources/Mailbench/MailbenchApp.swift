import SwiftUI

@main
struct MailbenchApp: App {
    // Writing to an engine that exited early must fail, not terminate the app.
    init() { signal(SIGPIPE, SIG_IGN) }

    @AppStorage(Preference.appearance) private var appearance = Appearance.dark

    var body: some Scene {
        WindowGroup { WorkspaceView().preferredColorScheme(appearance.colorScheme) }
            .defaultSize(width: 1200, height: 780)
            .commands { WorkspaceCommands() }
        Settings { SettingsView().preferredColorScheme(appearance.colorScheme) }
    }
}

struct WorkspaceCommands: Commands {
    @FocusedObject private var workspace: Workspace?

    var body: some Commands {
        SidebarCommands()
        CommandGroup(after: .newItem) {
            Button("Open Message…") {
                if let workspace, !workspace.inputs.usesFile(workspace.current) { workspace.tool = .message }
                workspace?.choose(workspace?.current == .reports ? .report : .message)
            }
            .keyboardShortcut("o")
            .disabled(workspace == nil)
        }
        CommandGroup(after: .pasteboard) {
            Button("Copy Command Line") { copyToPasteboard(workspace?.outcome.command ?? "") }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(workspace?.outcome.command.isEmpty ?? true)
        }
        CommandMenu("Test") {
            Button("Edit Target") { workspace?.focusRequests += 1 }
                .keyboardShortcut("l")
                .disabled(workspace == nil)
            Button(workspace?.current == .send ? "Send Message…" : "Run Test") { workspace?.start() }
                .keyboardShortcut("r")
                .disabled(!(workspace?.canRun ?? false))
            Button("Stop") { workspace?.cancel() }
                .keyboardShortcut(".")
                .disabled(workspace?.running == nil)
        }
        CommandMenu("Go") {
            ForEach(Array(Tool.groups.enumerated()), id: \.offset) { index, group in
                if index > 0 { Divider() }
                ForEach(group.tools) { tool in
                    if let position = Tool.shortcuts.firstIndex(of: tool) {
                        Button(tool.title) { workspace?.tool = tool }
                            .keyboardShortcut(KeyEquivalent(Character(String(position + 1))))
                    } else {
                        Button(tool.title) { workspace?.tool = tool }
                    }
                }
            }
            .disabled(workspace == nil)
        }
        CommandGroup(replacing: .help) {
            Link("Mailbench Help", destination: URL(string: "https://github.com/wfinken/mailtoolkit#readme")!)
        }
    }
}

@MainActor
func copyToPasteboard(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}
