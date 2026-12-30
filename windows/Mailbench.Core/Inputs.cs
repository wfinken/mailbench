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

    public bool UsesPassword => !Swaks && Username.Trim().Length > 0;
    public bool UsesFile(Tool tool) => tool == Tool.Message || (tool is Tool.Dkim or Tool.Dmarc && FromMessage);

    private static string[] Option(string flag, string value) => value.Trim().Length == 0 ? [] : [flag, value.Trim()];

    /// <summary>Engine arguments for a tool, or null while required fields are missing.</summary>
    public string[]? Arguments(Tool tool, bool dryRun = false)
    {
        string domain = Domain.Trim(), host = Host.Trim(), ip = Ip.Trim(), selector = Selector.Trim(), sender = Sender.Trim();
        var ehlo = Ehlo.Trim().Length == 0 ? DefaultEhlo : Ehlo.Trim();
        string[] connection = Security == Security.Automatic ? ["--ehlo", ehlo] : ["--ehlo", ehlo, "--tls-mode", Security.ToString().ToLowerInvariant()];
        string[] envelope = ["--ip", ip, "--mail-from", sender, "--ehlo", ehlo];
        var hasEnvelope = ip.Length > 0 && sender.Length > 0;
        if (UsesFile(tool) && File is null) return null;
        switch (tool)
        {
            case Tool.Domain:
                return domain.Length == 0 ? null : ["check", domain, .. Option("--selector", selector), .. Option("--ip", ip), .. Option("--smtp", host)];
            case Tool.Dns:
                return domain.Length == 0 ? null : ["dns", RecordType.ToLowerInvariant(), domain, .. Option("--resolver", Resolver), .. Tcp ? new[] { "--tcp" } : []];
            case Tool.Mx:
                return domain.Length == 0 ? null : ["mx", domain];
            case Tool.Ptr:
                return ip.Length == 0 ? null : ["ptr", ip];
            case Tool.Spf:
                return domain.Length == 0 ? null : ip.Length == 0 ? ["spf", "check", domain] : ["spf", "test", domain, "--ip", ip, "--ehlo", ehlo];
            case Tool.Dkim:
                if (FromMessage) return ["dkim", "verify", File!];
                return domain.Length == 0 || selector.Length == 0 ? null : ["dkim", "check", domain, "--selector", selector];
            case Tool.Dmarc:
                if (FromMessage) return hasEnvelope ? ["dmarc", "evaluate", File!, .. envelope] : null;
                return domain.Length == 0 ? null : ["dmarc", "check", domain];
            case Tool.Smtp:
                return host.Length == 0 ? null : ["smtp", "test", host, .. connection];
            case Tool.Tls:
                return host.Length == 0 ? null : ["tls", host, .. connection];
            case Tool.Message:
                if (Authenticate) return hasEnvelope ? ["auth", File!, .. envelope] : null;
                return ["message", "inspect", File!];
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
