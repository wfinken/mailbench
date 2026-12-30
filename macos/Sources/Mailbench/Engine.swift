import Foundation
import Security

struct EngineError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

/// Runs the bundled `mailbench` command and decodes its JSON session.
enum Engine {
    static func executable(override: String) -> String {
        if !override.isEmpty { return override }
        return Bundle.main.url(forResource: "mailbench", withExtension: nil)?.path ?? "/usr/local/bin/mailbench"
    }
    static func commandLine(_ arguments: [String]) -> String {
        (["mailbench"] + arguments).map(quoted).joined(separator: " ")
    }
    private static func quoted(_ argument: String) -> String {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:@=")
        if !argument.isEmpty, argument.unicodeScalars.allSatisfy(safe.contains) { return argument }
        return "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Canceling the surrounding task terminates the process.
    static func run(_ arguments: [String], override: String, password: String? = nil) async throws -> Session {
        let path = executable(override: override)
        guard FileManager.default.isExecutableFile(atPath: path) else {
            throw EngineError("The mailbench engine wasn’t found at \(path). Choose it in Settings, or use the bundled app.")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments + ["--json"]
        let output = Pipe(), errors = Pipe(), input = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.standardInput = input
        try Task.checkCancellation()
        try process.run()
        if let password { try? input.fileHandleForWriting.write(contentsOf: Data((password + "\n").utf8)) }
        try? input.fileHandleForWriting.close()

        let (data, message): (Data, Data) = await withTaskCancellationHandler {
            // Drain both pipes while the child runs to avoid full-pipe deadlocks on large reports.
            async let stdout = drain(output)
            async let stderr = drain(errors)
            return await (stdout, stderr)
        } onCancel: {
            process.terminate()
        }
        try Task.checkCancellation()
        guard let session = try? JSONDecoder().decode(Session.self, from: data) else {
            let detail = String(data: message, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw EngineError(detail.isEmpty ? "The engine returned an unreadable result." : detail)
        }
        guard session.schema_version == 1 else {
            throw EngineError("This engine uses result format \(session.schema_version), which this version of Mailbench can’t read.")
        }
        return session
    }
    private static func drain(_ pipe: Pipe) async -> Data {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: pipe.fileHandleForReading.readDataToEndOfFile())
            }
        }
    }
}

enum Keychain {
    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "Mailbench.SMTP", kSecAttrAccount as String: account]
    }
    private static func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw EngineError(SecCopyErrorMessageString(status, nil) as String? ?? "Keychain error \(status)")
        }
    }
    static func save(account: String, password: String) throws {
        let data = Data(password.utf8)
        let status = SecItemUpdate(query(account) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var values = query(account)
            values[kSecValueData as String] = data
            try check(SecItemAdd(values as CFDictionary, nil))
        } else {
            try check(status)
        }
    }
    static func delete(account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
    }
    static func load(account: String) throws -> String {
        var values = query(account)
        values[kSecReturnData as String] = true
        values[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        try check(SecItemCopyMatching(values as CFDictionary, &item))
        return (item as? Data).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    }
}
