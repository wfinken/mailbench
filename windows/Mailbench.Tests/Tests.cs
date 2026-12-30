using System.Text.Json;
using Mailbench;
using Xunit;

public class Tests
{
    [Fact]
    public void RequiredFieldsGateEachTool()
    {
        // The test server only needs its port, which has a default.
        foreach (var tool in Enum.GetValues<Tool>().Where(t => t != Tool.Listen)) Assert.Null(new Inputs().Arguments(tool));
        var inputs = new Inputs { Domain = " example.com " };
        Assert.Equal(["check", "example.com"], inputs.Arguments(Tool.Domain)!);
        Assert.Equal(["dkim", "discover", "example.com"], inputs.Arguments(Tool.Dkim)!);
        inputs.Selector = "s1";
        Assert.Equal(["dkim", "check", "example.com", "--selector", "s1"], inputs.Arguments(Tool.Dkim)!);
        inputs.FromMessage = true;
        Assert.Null(inputs.Arguments(Tool.Dkim));
        inputs.File = @"C:\a b.eml";
        Assert.Equal(["dkim", "verify", @"C:\a b.eml"], inputs.Arguments(Tool.Dkim)!);
        Assert.Null(inputs.Arguments(Tool.Dmarc));
    }
    [Fact]
    public void AutomaticSecurityLeavesPortDetectionToTheEngine()
    {
        var inputs = new Inputs { Host = "mail.example.com:465" };
        Assert.Equal(["tls", "mail.example.com:465", "--ehlo", "mailbench.local"], inputs.Arguments(Tool.Tls)!);
        inputs.Security = Security.Starttls;
        Assert.Equal(["--tls-mode", "starttls"], inputs.Arguments(Tool.Smtp)![^2..]);
    }
    [Fact]
    public void PasswordsNeverBecomeArguments()
    {
        var inputs = new Inputs { Host = "mail.example.com:587", Sender = "a@example.com", Recipient = "b@example.net", Username = "user", Password = "hunter2" };
        var arguments = inputs.Arguments(Tool.Send)!;
        Assert.Contains("--password-stdin", arguments);
        Assert.DoesNotContain("hunter2", arguments);
        inputs.Swaks = true;
        Assert.False(inputs.UsesPassword);
        Assert.DoesNotContain("--username", inputs.Arguments(Tool.Send)!);
    }
    [Fact]
    public void NewToolsBuildTheirCommands()
    {
        var inputs = new Inputs();
        Assert.Equal(["listen", "--bind", "2525", "--behavior", "accept", "--count", "1", "--for", "300"], inputs.Arguments(Tool.Listen)!);
        inputs.Port = "70000";
        Assert.Null(inputs.Arguments(Tool.Listen));
        (inputs.Domain, inputs.Senders, inputs.UsesMx) = ("example.com", "192.0.2.1, 192.0.2.2", false);
        Assert.Equal(["records", "example.com", "--ip", "192.0.2.1", "--ip", "192.0.2.2", "--policy", "none"], inputs.Arguments(Tool.Records)!);
        inputs.File = "a.eml";
        Assert.Null(inputs.Arguments(Tool.Compare));
        inputs.After = "b.eml";
        Assert.Equal(["message", "compare", "a.eml", "b.eml"], inputs.Arguments(Tool.Compare)!);
        inputs.CheckKeys = false;
        Assert.Equal(["message", "analyze", "a.eml", "--offline"], inputs.Arguments(Tool.Message)!);
        Assert.Null(inputs.Arguments(Tool.Reports));
    }
    [Fact]
    public void DrawsTestsItHasNeverSeen()
    {
        var finding = JsonSerializer.Deserialize<Finding>("""{"test":"new","target":"x","status":"PASS","summary":"","evidence":{"title":"New Test","facts":[{"label":"A","value":"1"}],"rows":[{"tag":"ok","value":"v","detail":"d"}]},"next_steps":[],"duration_ms":0}""")!;
        Assert.Equal("New Test", finding.Title);
        Assert.Equal(("A", "1"), Facts.Details(finding).Single());
        Assert.Equal(new RecordRow("ok", "v", "d"), Facts.Records(finding).Single());
    }
    [Fact]
    public void DecodesAndSummarizesSessions()
    {
        var session = JsonSerializer.Deserialize<Session>("""
            {"schema_version":1,"id":"x","timestamp":"2026-12-30T15:22:24.120952+00:00","target":"example.com","findings":[
            {"test":"mx","target":"example.com","status":"PASS","summary":"","evidence":{"records":[{"preference":10,"host":"m.example.com.","addresses":["192.0.2.1"]}]},"next_steps":[],"duration_ms":3},
            {"test":"spf.dns","target":"example.com","status":"WARN","summary":"","evidence":null,"next_steps":[],"duration_ms":0}]}
            """)!;
        Assert.Equal("1 warning, 1 passed", session.Tally);
        Assert.Equal(Status.Warn, session.Worst);
        Assert.Equal(1, session.Focus);
        Assert.Equal(new RecordRow("10", "m.example.com.", "192.0.2.1"), Facts.Records(session.Findings[0]).Single());
        Assert.Contains("\"status\": \"WARN\"", session.ToJson());
    }
    [Fact]
    public void CertificateDatesAreReadable()
    {
        var tls = JsonDocument.Parse("""{"not_after":"Mar  9 17:38:16 2027 +00:00","days_remaining":69}""").RootElement;
        var rows = Facts.Certificate(tls);
        Assert.StartsWith("Mar ", rows[0].Value);
        Assert.Contains("2027 at", rows[0].Value);
        Assert.Equal(("Remaining", "69 days"), rows[1]);
    }
    [Fact]
    public void CommandLineQuotesForPowerShell() =>
        Assert.Equal("mailbench send 'it''s' '' '$x'", Engine.CommandLine(["send", "it's", "", "$x"]));
    [Fact]
    public void EveryToolIsReachable() =>
        Assert.Equal(Enum.GetValues<Tool>().Where(t => t != Tool.Settings).Order(), ToolText.Groups.SelectMany(g => g.Tools).Order());
    [Fact]
    public void DamagedSettingsFallBackToDefaults()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString(), "settings.json");
        new Settings { Timeout = 30, Appearance = Appearance.Light }.Save(path);
        Assert.Equal((30, Appearance.Light), (Settings.Load(path).Timeout, Settings.Load(path).Appearance));
        File.WriteAllText(path, "{");
        Assert.Equal(Settings.DefaultTimeout, Settings.Load(path).Timeout);
        Directory.Delete(Path.GetDirectoryName(path)!, true);
    }
    /// <summary>Set MAILBENCH_ENGINE to also run against a real build.</summary>
    [Fact]
    public async Task RunsARealEngine()
    {
        if (Environment.GetEnvironmentVariable("MAILBENCH_ENGINE") is not { Length: > 0 } engine) return;
        var arguments = new Inputs { Host = "localhost:2525", Sender = "a@example.com", Recipient = "b@example.net", Body = "Hello 🌍" }.Arguments(Tool.Send, dryRun: true)!;
        var session = await Engine.Run(arguments, engine);
        Assert.Equal("Message Preview", session.Findings[0].Title);
        Assert.NotEmpty(Facts.Details(session.Findings[0]));
        await Assert.ThrowsAsync<EngineException>(() => Engine.Run(["nonsense"], engine));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Engine.Run(["doctor"], engine, cancel: new CancellationToken(true)));
    }
}
