namespace Mailbench;

public enum Tool { Domain, Message, Smtp, Tls, Send, Spf, Dkim, Dmarc, Dns, Mx, Ptr, History, Profiles, Settings }

public static class ToolText
{
    public static readonly (string Title, Tool[] Tools)[] Groups =
    [
        ("Diagnose", [Tool.Domain, Tool.Message]),
        ("Mail Server", [Tool.Smtp, Tool.Tls, Tool.Send]),
        ("Authentication", [Tool.Spf, Tool.Dkim, Tool.Dmarc]),
        ("DNS", [Tool.Dns, Tool.Mx, Tool.Ptr]),
        ("Library", [Tool.History, Tool.Profiles]),
    ];
    public static string Title(this Tool tool) => tool switch
    {
        Tool.Domain => "Domain Check",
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
        Tool.Message => "Drop an .eml file here, or choose one. The message stays on this PC.",
        _ => "",
    };
}
