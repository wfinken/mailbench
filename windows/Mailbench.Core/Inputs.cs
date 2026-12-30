namespace Mailbench;

public enum Security { Automatic, Starttls, Implicit, Off }

/// <summary>Form values shared by the tools, so a domain typed in one is ready in the next.</summary>
public sealed class Inputs
{
    public const string DefaultEhlo = "mailbench.local";
    public static readonly string[] RecordTypes = ["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "SRV", "CAA", "PTR"];
    public static readonly string[] SecurityTitles = ["Automatic", "STARTTLS", "Implicit TLS", "None"];

    public string Domain { get; set; } = "";
    public string Host { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Selector { get; set; } = "";
    public string Ehlo { get; set; } = DefaultEhlo;
    public string RecordType { get; set; } = "A";
    public string Resolver { get; set; } = "";
    public bool Tcp { get; set; }
    public Security Security { get; set; }
    /// <summary>For DKIM and DMARC: check a received message instead of the published record.</summary>
    public bool FromMessage { get; set; }
    public string? File { get; set; }
    public bool Authenticate { get; set; }
    public string Sender { get; set; } = "";
    public string Recipient { get; set; } = "";
    public string Subject { get; set; } = "[MAILBENCH] SMTP Test";
    public string Body { get; set; } = "Mailbench implementation test.";
    public bool Html { get; set; }
    public bool Swaks { get; set; }
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";

    public static readonly (string Value, string Title)[] Behaviors =
    [
        ("accept", "Accept mail"), ("greylist", "Refuse once, then accept"), ("reject", "Unknown user (550)"), ("tempfail", "Temporary error (451)"),
        ("full", "Mailbox full (452)"), ("reject-content", "Refuse as spam (554)"), ("drop", "Drop the connection"), ("busy", "Too busy (421)"),
    ];
    public static readonly (string Value, string Title)[] Policies = [("none", "Watch only"), ("quarantine", "Send to spam"), ("reject", "Reject")];
    public string Lookup { get; set; } = "";
    public string Failure { get; set; } = "";
    /// <summary>For Compare Messages: the copy as received.</summary>
    public string? After { get; set; }
    public string? Report { get; set; }
    public bool CheckKeys { get; set; } = true;
    public bool Connect { get; set; }
    public string Port { get; set; } = "2525";
    public string Behavior { get; set; } = "accept";
    public bool SignIn { get; set; }
    public string Mailbox { get; set; } = "";
    public string RelayTo { get; set; } = "";
    public string Senders { get; set; } = "";
    public string Services { get; set; } = "";
    public bool UsesMx { get; set; } = true;
    public string Policy { get; set; } = "none";
    public string ReportTo { get; set; } = "";
    public string PolicyHosts { get; set; } = "";

    public bool UsesPassword => !Swaks && Username.Trim().Length > 0;
    public bool UsesFile(Tool tool) => tool is Tool.Message or Tool.Compare or Tool.Scrub or Tool.Reports || (tool is Tool.Dkim or Tool.Dmarc && FromMessage);

    private static string[] Option(string flag, string value) => value.Trim().Length == 0 ? [] : [flag, value.Trim()];

    /// <summary>The file a tool opens first.</summary>
    public string? FileFor(Tool tool) => tool == Tool.Reports ? Report : File;
    /// <summary>Repeats a flag for each item in a list typed with spaces or commas.</summary>
    private static IEnumerable<string> Each(string flag, string value) =>
        value.Split([',', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).SelectMany(item => new[] { flag, item });

    /// <summary>Engine arguments for a tool, or null while required fields are missing.</summary>
    public string[]? Arguments(Tool tool, bool dryRun = false)
    {
        string domain = Domain.Trim(), host = Host.Trim(), ip = Ip.Trim(), selector = Selector.Trim(), sender = Sender.Trim();
        var ehlo = Ehlo.Trim().Length == 0 ? DefaultEhlo : Ehlo.Trim();
        string[] connection = Security == Security.Automatic ? ["--ehlo", ehlo] : ["--ehlo", ehlo, "--tls-mode", Security.ToString().ToLowerInvariant()];
        string[] envelope = ["--ip", ip, "--mail-from", sender, "--ehlo", ehlo];
        var hasEnvelope = ip.Length > 0 && sender.Length > 0;
        if (UsesFile(tool) && FileFor(tool) is null) return null;
        switch (tool)
        {
            case Tool.Domain:
                return domain.Length == 0 ? null : ["check", domain, .. Option("--selector", selector), .. Option("--ip", ip), .. Option("--smtp", host)];
            case Tool.Dns:
                return domain.Length == 0 ? null : ["dns", RecordType.ToLowerInvariant(), domain, .. Option("--resolver", Resolver), .. Tcp ? new[] { "--tcp" } : []];
            case Tool.Mx:
                return domain.Length == 0 ? null : Connect ? ["mx", domain, "--probe", "--ehlo", ehlo] : ["mx", domain];
            case Tool.Policies:
                return domain.Length == 0 ? null : ["policies", domain];
            case Tool.Reputation:
                return Lookup.Trim().Length == 0 ? null : ["reputation", Lookup.Trim(), .. Option("--resolver", Resolver)];
            case Tool.Reports:
                return ["aggregate", Report!];
            case Tool.Compare:
                return After is null ? null : ["message", "compare", File!, After];
            case Tool.Scrub:
                return ["message", "scrub", File!];
            case Tool.Bounce:
                return Failure.Trim().Length == 0 ? null : ["bounce", "--text", Failure.Trim()];
            case Tool.Listen:
                if (!ushort.TryParse(Port.Trim(), out var port) || port == 0) return null;
                return ["listen", "--bind", port.ToString(), "--behavior", Behavior, "--count", "1", "--for", "300", .. SignIn ? new[] { "--auth" } : []];
            case Tool.Probe:
                if (host.Length == 0) return null;
                return ["probe", host, "--authorized", .. connection, .. Option("--domain", domain), .. Option("--to", Mailbox), .. Option("--relay-to", RelayTo)];
            case Tool.Records:
                if (domain.Length == 0) return null;
                return ["records", domain, .. UsesMx ? new[] { "--mx" } : [], .. Each("--ip", Senders), .. Each("--include", Services),
                    "--policy", Policy, .. Option("--report-to", ReportTo), .. Each("--mta-sts", PolicyHosts)];
            case Tool.Ptr:
                return ip.Length == 0 ? null : ["ptr", ip];
            case Tool.Spf:
                return domain.Length == 0 ? null : ip.Length == 0 ? ["spf", "check", domain] : ["spf", "test", domain, "--ip", ip, "--ehlo", ehlo];
            case Tool.Dkim:
                if (FromMessage) return ["dkim", "verify", File!];
                if (domain.Length == 0) return null;
                return selector.Length == 0 ? ["dkim", "discover", domain] : ["dkim", "check", domain, "--selector", selector];
            case Tool.Dmarc:
                if (FromMessage) return hasEnvelope ? ["dmarc", "evaluate", File!, .. envelope] : null;
                return domain.Length == 0 ? null : ["dmarc", "check", domain];
            case Tool.Smtp:
                return host.Length == 0 ? null : ["smtp", "test", host, .. connection];
            case Tool.Tls:
                return host.Length == 0 ? null : ["tls", host, .. connection];
            case Tool.Message:
                if (Authenticate) return hasEnvelope ? ["auth", File!, .. envelope] : null;
                return CheckKeys ? ["message", "analyze", File!] : ["message", "analyze", File!, "--offline"];
            case Tool.Send:
                if (host.Length == 0 || sender.Length == 0 || Recipient.Trim().Length == 0) return null;
                List<string> arguments = [Swaks ? "swaks" : "send", host, "--from", sender, "--to", Recipient.Trim(), "--subject", Subject, "--body", Body, .. connection];
                if (Html && !Swaks) arguments.Add("--html");
                if (UsesPassword) arguments.AddRange(["--username", Username.Trim(), "--password-stdin"]);
                if (dryRun) arguments.Add("--dry-run");
                return [.. arguments];
            default:
                return null;
        }
    }
}
