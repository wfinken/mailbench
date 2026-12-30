namespace Mailbench;

public enum Tool { Domain, Message, Smtp, Tls, Send, Spf, Dkim, Dmarc, Dns, Mx, Ptr, Policies, Reputation, Reports, Compare, Bounce, Scrub, Listen, Probe, Records, History, Profiles, Settings }

public static class ToolText
{
    public static readonly (string Title, Tool[] Tools)[] Groups =
    [
        ("Diagnose", [Tool.Domain, Tool.Policies, Tool.Reputation, Tool.Reports]),
        ("Messages", [Tool.Message, Tool.Compare, Tool.Bounce, Tool.Scrub]),
        ("Mail Server", [Tool.Smtp, Tool.Tls, Tool.Send, Tool.Listen, Tool.Probe]),
        ("Authentication", [Tool.Spf, Tool.Dkim, Tool.Dmarc, Tool.Records]),
        ("DNS", [Tool.Dns, Tool.Mx, Tool.Ptr]),
        ("Library", [Tool.History, Tool.Profiles]),
    ];
    public static string Title(this Tool tool) => tool switch
    {
        Tool.Domain => "Domain Check",
        Tool.Policies => "Domain Policies",
        Tool.Reports => "Report Reader",
        Tool.Compare => "Compare Messages",
        Tool.Bounce => "Bounce Explainer",
        Tool.Scrub => "Share-Safe Copy",
        Tool.Listen => "Test Server",
        Tool.Probe => "Security Probe",
        Tool.Records => "Record Builder",
        Tool.Message => "Message Inspector",
        Tool.Smtp => "SMTP Session",
        Tool.Tls => "TLS Certificate",
        Tool.Send => "Send Test Message",
        Tool.Spf => "SPF",
        Tool.Dkim => "DKIM",
        Tool.Dmarc => "DMARC",
        Tool.Dns => "DNS Lookup",
        Tool.Mx => "MX Records",
        Tool.Ptr => "Reverse DNS",
        _ => tool.ToString(),
    };
    public static string Explanation(this Tool tool) => tool switch
    {
        Tool.Policies => "Checks MTA-STS, TLS reporting, DANE, BIMI and mail app setup.",
        Tool.Reputation => "Checks blocklists, ownership and domain age. Those services see what you look up.",
        Tool.Reports => "Reads DMARC and TLS reports: XML, JSON, zip, gzip, or the email they came in.",
        Tool.Compare => "Shows what a gateway or mailing list changed between two copies of a message.",
        Tool.Bounce => "Paste an error or bounce text. For a bounce saved as .eml, use the Message Inspector.",
        Tool.Scrub => "Replaces names, addresses, hosts and content so you can share a message’s structure.",
        Tool.Listen => "Receives one message on this PC, then inspects it. Nothing is delivered.",
        Tool.Probe => "Checks a server you run for open relay and known SMTP attacks.",
        Tool.Records => "Writes records to paste into your DNS. Mailbench never changes DNS itself.",
        Tool.Domain => "Checks MX, SPF, DKIM and DMARC together. Nothing is sent.",
        Tool.Send => "Sends one message to the recipient. A message the server accepts can’t be recalled.",
        Tool.Smtp => "Connects, negotiates TLS and lists the server’s capabilities. No message is sent.",
        Tool.Tls => "Connects and verifies the server’s certificate and hostname.",
        Tool.Spf => "Add a sending IP address to test whether it’s authorized to send for this domain.",
        Tool.Dkim => "Checks the public key a domain publishes, or the signatures on a message you received.",
        Tool.Dmarc => "Checks the policy a domain publishes, or evaluates a message you received.",
        Tool.Dns => "Leave the resolver empty to use this PC’s DNS settings.",
        Tool.Mx => "Lists the servers that receive email for a domain, in order of preference.",
        Tool.Ptr => "Finds the hostname for an IP address and confirms that it resolves back.",
        Tool.Message => "Explains the route, signatures and warning signs. The message stays on this PC.",
        _ => "",
    };
}
