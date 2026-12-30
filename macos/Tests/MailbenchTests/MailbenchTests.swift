import XCTest
@testable import Mailbench

final class MailbenchTests: XCTestCase {
    func testRequiredFieldsGateEachTool() {
        // The test server only needs its port, which has a default.
        for tool in Tool.allCases where tool != .listen { XCTAssertNil(Inputs().arguments(for: tool), tool.title) }
        var inputs = Inputs()
        inputs.domain = " example.com "
        XCTAssertEqual(inputs.arguments(for: .domain), ["check", "example.com"])
        XCTAssertEqual(inputs.arguments(for: .dkim), ["dkim", "discover", "example.com"])
        inputs.selector = "s1"
        XCTAssertEqual(inputs.arguments(for: .dkim), ["dkim", "check", "example.com", "--selector", "s1"])
        inputs.source = .message
        inputs.file = URL(fileURLWithPath: "/tmp/a.eml")
        XCTAssertEqual(inputs.arguments(for: .dkim), ["dkim", "verify", "/tmp/a.eml"])
        XCTAssertNil(inputs.arguments(for: .dmarc))
    }
    func testAutomaticSecurityLeavesPortDetectionToTheEngine() {
        var inputs = Inputs()
        inputs.host = "mail.example.com:465"
        XCTAssertEqual(inputs.arguments(for: .tls), ["tls", "mail.example.com:465", "--ehlo", "mailbench.local"])
        inputs.tls = .starttls
        XCTAssertEqual(inputs.arguments(for: .smtp)?.suffix(2), ["--tls-mode", "starttls"])
    }
    func testPasswordsNeverBecomeArguments() {
        var inputs = Inputs()
        inputs.host = "mail.example.com:587"; inputs.sender = "a@example.com"; inputs.recipient = "b@example.net"
        inputs.username = "user"; inputs.password = "hunter2"
        let arguments = inputs.arguments(for: .send)!
        XCTAssertTrue(arguments.contains("--password-stdin"))
        XCTAssertFalse(arguments.contains("hunter2"))
        inputs.swaks = true
        XCTAssertFalse(inputs.usesPassword)
        XCTAssertFalse(inputs.arguments(for: .send)!.contains("--username"))
    }
    func testNewToolsBuildTheirCommands() {
        var inputs = Inputs()
        XCTAssertEqual(inputs.arguments(for: .listen), ["listen", "--bind", "2525", "--behavior", "accept", "--count", "1", "--for", "300"])
        inputs.port = "70000"
        XCTAssertNil(inputs.arguments(for: .listen))
        inputs.domain = "example.com"; inputs.senders = "192.0.2.1, 192.0.2.2"; inputs.usesMX = false
        XCTAssertEqual(inputs.arguments(for: .records), ["records", "example.com", "--ip", "192.0.2.1", "--ip", "192.0.2.2", "--policy", "none"])
        inputs.file = URL(fileURLWithPath: "/tmp/a.eml")
        XCTAssertNil(inputs.arguments(for: .compare))
        inputs.after = URL(fileURLWithPath: "/tmp/b.eml")
        XCTAssertEqual(inputs.arguments(for: .compare), ["message", "compare", "/tmp/a.eml", "/tmp/b.eml"])
        inputs.checkKeys = false
        XCTAssertEqual(inputs.arguments(for: .message), ["message", "analyze", "/tmp/a.eml", "--offline"])
        XCTAssertEqual(Tool.shortcuts.count, 9)
    }
    func testDecodesAndSummarizesSessions() throws {
        let json = """
        {"schema_version":1,"id":"x","timestamp":"2026-12-30T15:22:24.120952+00:00","target":"example.com","findings":[
        {"test":"mx","target":"example.com","status":"PASS","summary":"","evidence":{"records":[{"preference":10}]},"next_steps":[],"duration_ms":3},
        {"test":"spf.dns","target":"example.com","status":"WARN","summary":"","evidence":null,"next_steps":[],"duration_ms":0}]}
        """
        let session = try JSONDecoder().decode(Session.self, from: Data(json.utf8))
        XCTAssertEqual(session.tally, "1 warning, 1 passed")
        XCTAssertEqual(session.worst, .warn)
        XCTAssertEqual(session.date.timeIntervalSince1970, 1_798_644_144)
        XCTAssertEqual(session.findings[0].evidence["records"].items[0]["preference"].text, "10")
    }
    func testCommandLineQuoting() {
        XCTAssertEqual(Engine.commandLine(["send", "it's", ""]), "mailbench send 'it'\\''s' ''")
    }
    func testEveryToolIsReachable() {
        XCTAssertEqual(Set(Tool.groups.flatMap(\.tools)), Set(Tool.allCases))
    }
}
