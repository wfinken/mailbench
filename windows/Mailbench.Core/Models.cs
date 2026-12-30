using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Mailbench;

[JsonConverter(typeof(JsonStringEnumConverter<Status>))]
public enum Status
{
    // In order of severity.
    [JsonStringEnumMemberName("SKIP")] Skip,
    [JsonStringEnumMemberName("INFO")] Info,
    [JsonStringEnumMemberName("PASS")] Pass,
    [JsonStringEnumMemberName("WARN")] Warn,
    [JsonStringEnumMemberName("FAIL")] Fail,
    [JsonStringEnumMemberName("ERROR")] Error,
}

public static class StatusText
{
    public static string Title(this Status status) => status switch
    {
        Status.Pass => "Passed",
        Status.Warn => "Warning",
        Status.Fail => "Failed",
        Status.Skip => "Skipped",
        Status.Info => "Information",
        _ => "Error",
    };
    public static string Counted(this Status status, int count) => status switch
    {
        Status.Pass => $"{count} passed",
        Status.Fail => $"{count} failed",
        Status.Warn => count == 1 ? "1 warning" : $"{count} warnings",
        Status.Error => count == 1 ? "1 error" : $"{count} errors",
        Status.Skip => $"{count} skipped",
        _ => $"{count} informational",
    };
}

public sealed record Finding(
    [property: JsonPropertyName("test")] string Test,
    [property: JsonPropertyName("target")] string Target,
    [property: JsonPropertyName("status")] Status Status,
    [property: JsonPropertyName("summary")] string Summary,
    [property: JsonPropertyName("evidence")] JsonElement Evidence,
    [property: JsonPropertyName("next_steps")] string[] NextSteps,
    [property: JsonPropertyName("duration_ms")] long DurationMs)
{
    [JsonIgnore]
    public string Title => Evidence.At("title").Text() is { Length: > 0 } named ? named : Test switch // Newer tests name themselves.
    {
        "mx" => "MX Records",
        "ptr" => "Reverse DNS",
        "dns" => "DNS Lookup",
        "spf.dns" => "SPF Record",
        "spf" => "SPF Authorization",
        "dkim.dns" => "DKIM Key",
        "dkim.verify" => "DKIM Signature",
        "dmarc.dns" => "DMARC Policy",
        "dmarc.evaluate" => "DMARC Alignment",
        "smtp" => "SMTP Session",
        "message" => "Message",
        "message.build" => "Message Preview",
        "swaks" or "swaks.command" => "Swaks",
        "delivery" => "Delivery",
        "configuration" => "Configuration",
        "doctor.platform" => "Platform",
        "doctor.dns" => "System Resolver",
        "doctor.dependency" => Target,
        _ => Test,
    };

    /// <summary>The tool whose icon and color stand for this finding.</summary>
    [JsonIgnore]
    public Tool Tool => Test switch
    {
        "mx" => Tool.Mx,
        "ptr" => Tool.Ptr,
        "dns" => Tool.Dns,
        "spf" or "spf.dns" or "spf.tree" => Tool.Spf,
        "dkim.dns" or "dkim.verify" or "dkim.explain" or "dkim.discover" or "arc" => Tool.Dkim,
        "blocklists" or "network" or "registration" => Tool.Reputation,
        "mta-sts" or "tls-rpt" or "dane" or "bimi" or "mail-apps" => Tool.Policies,
        "bounce" => Tool.Bounce,
        "records" => Tool.Records,
        "message.scrub" => Tool.Scrub,
        _ when Test.StartsWith("compare.") => Tool.Compare,
        _ when Test.StartsWith("report.") => Tool.Reports,
        _ when Test.StartsWith("listen") => Tool.Listen,
        _ when Test.StartsWith("probe") => Tool.Probe,
        "dmarc.dns" or "dmarc.evaluate" => Tool.Dmarc,
        "smtp" => Tool.Smtp,
        "delivery" or "swaks" or "swaks.command" => Tool.Send,
        _ => Tool.Message,
    };
}

public sealed record Session(
    [property: JsonPropertyName("schema_version")] int SchemaVersion,
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("timestamp")] DateTimeOffset Timestamp,
    [property: JsonPropertyName("target")] string Target,
    [property: JsonPropertyName("findings")] Finding[] Findings)
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    [JsonIgnore] public Status Worst => Findings.Length == 0 ? Status.Info : Findings.Max(f => f.Status);
    [JsonIgnore]
    public string Tally
    {
        get
        {
            var parts = new[] { Status.Error, Status.Fail, Status.Warn, Status.Pass }
                .Select(status => (status, count: Findings.Count(f => f.Status == status)))
                .Where(x => x.count > 0).Select(x => x.status.Counted(x.count)).ToArray();
            return parts.Length == 0 ? "Completed" : string.Join(", ", parts);
        }
    }
    /// <summary>The finding to open first: the most serious problem, or simply the first.</summary>
    [JsonIgnore] public int Focus => Worst > Status.Pass ? Array.FindIndex(Findings, f => f.Status == Worst) : 0;
    [JsonIgnore] public JsonElement[] Transcript => Findings.Select(f => f.Evidence.At("transcript").Items()).FirstOrDefault(t => t.Length > 0) ?? [];
    [JsonIgnore] public Tool Tool => Findings.Length == 1 ? Findings[0].Tool : Tool.Domain;
    public string ToJson() => JsonSerializer.Serialize(this, Indented);
}

public sealed record Profile(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("domain")] string Domain,
    [property: JsonPropertyName("smtp")] ProfileServer Smtp)
{
    [JsonIgnore] public string Server => $"{Smtp.Host}:{Smtp.Port}";
}
public sealed record ProfileServer([property: JsonPropertyName("host")] string Host, [property: JsonPropertyName("port")] int Port);

/// <summary>Forgiving access to evidence, whose shape differs by test.</summary>
public static class Evidence
{
    public static JsonElement At(this JsonElement element, string key) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(key, out var value) ? value : default;
    /// <summary>Scalar text for display; empty for containers and null.</summary>
    public static string Text(this JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString() ?? "",
        JsonValueKind.Number => element.GetRawText(),
        JsonValueKind.True => "Yes",
        JsonValueKind.False => "No",
        _ => "",
    };
    public static JsonElement[] Items(this JsonElement element) => element.ValueKind == JsonValueKind.Array ? [.. element.EnumerateArray()] : [];
    public static bool IsTrue(this JsonElement element) => element.ValueKind == JsonValueKind.True;
}

public sealed record RecordRow(string Tag, string Value, string Detail);

/// <summary>Turns a finding's evidence into labeled rows for display.</summary>
public static class Facts
{
    public static string RecordText(Finding finding)
    {
        var single = finding.Evidence.At("record").Text();
        return single.Length > 0 ? single
            : string.Join("\n", finding.Evidence.At("records").Items().Select(i => i.Text()).Where(t => t.Length > 0));
    }
    public static RecordRow[] Records(Finding finding)
    {
        var rows = finding.Evidence.At("rows").Items();
        if (rows.Length > 0) return [.. rows.Select(r => new RecordRow(r.At("tag").Text(), r.At("value").Text(), r.At("detail").Text()))];
        var items = finding.Evidence.At("records").Items();
        static string Addresses(JsonElement item) => string.Join(", ", item.At("addresses").Items().Select(a => a.Text()));
        return finding.Test switch
        {
            "mx" => [.. items.Select(i => new RecordRow(i.At("preference").Text(), i.At("host").Text(), Addresses(i)))],
            "ptr" => [.. items.Select(i => new RecordRow(i.At("matches").IsTrue() ? "match" : "differs", i.At("hostname").Text(), Addresses(i)))],
            "dns" => [.. items.Select(i => new RecordRow(i.At("type").Text(), i.At("value").Text(), $"TTL {i.At("ttl").Text()}"))],
            _ => [],
        };
    }
    public static (string Label, string Value)[] Policy(Finding finding)
    {
        var tags = finding.Evidence.At("tags");
        if (tags.ValueKind != JsonValueKind.Object) return [];
        return [.. tags.EnumerateObject().Where(t => t.Name != "v").OrderBy(t => t.Name, StringComparer.Ordinal).Select(tag =>
        {
            var value = tag.Value.Text();
            return tag.Name switch
            {
                "p" => ("Policy", value),
                "sp" => ("Subdomains", value),
                "adkim" => ("DKIM alignment", value == "s" ? "strict" : "relaxed"),
                "aspf" => ("SPF alignment", value == "s" ? "strict" : "relaxed"),
                "pct" => ("Percentage", value),
                "rua" => ("Aggregate to", value.Replace(",", "\n")),
                "ruf" => ("Failures to", value.Replace(",", "\n")),
                "fo" => ("Failure options", value),
                _ => (tag.Name, value),
            };
        })];
    }
    public static (string Label, string Value)[] Certificate(JsonElement tls)
    {
        var days = tls.At("days_remaining").Text();
        (string, string Value)[] rows =
        [
            ("Subject", tls.At("subject").Text()),
            ("Issuer", tls.At("issuer").Text()),
            ("DNS names", string.Join("\n", tls.At("dns_names").Items().Select(n => n.Text()))),
            ("Expires", Expiry(tls.At("not_after").Text())),
            ("Remaining", days.Length == 0 ? "" : $"{days} days"),
        ];
        return [.. rows.Where(r => r.Value.Length > 0)];
    }
    private static string Expiry(string raw) =>
        DateTimeOffset.TryParseExact(raw, "MMM d HH:mm:ss yyyy zzz", CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out var date)
            ? date.ToLocalTime().ToString("MMM d, yyyy 'at' h:mm tt", CultureInfo.InvariantCulture) : raw;

    public static string[] Capabilities(Finding finding) =>
        [.. finding.Evidence.At("extensions").Items().Skip(1).Select(e => e.Text()).Where(t => t.Length > 4).Select(t => t[4..])];

    private static readonly (string Key, string Label)[] Known =
    [
        ("answer", "DNS answer"), ("resolver", "Resolver"), ("policy_domain", "Published at"), ("key_type", "Key type"),
        ("key_bits", "Key size"), ("result", "Result"), ("ip", "Sending IP"), ("mail_from", "Envelope from"), ("from", "From"),
        ("to", "To"), ("subject", "Subject"), ("content_type", "Content type"), ("mime_parts", "MIME parts"), ("size_bytes", "Size"),
        ("dkim_alignment", "DKIM alignment"), ("spf_alignment", "SPF alignment"), ("trace_id", "Trace ID"),
    ];
    public static (string Label, string Value)[] Details(Finding finding) =>
        [.. finding.Evidence.At("facts").Items().Select(f => (f.At("label").Text(), f.At("value").Text())), .. Known.Select(k => (k.Key, k.Label, Value: finding.Evidence.At(k.Key).Text())).Where(k => k.Value.Length > 0).Select(k => (k.Label, k.Key switch
        {
            "key_bits" => k.Value + " bits",
            "size_bytes" => k.Value + " bytes",
            _ => k.Value,
        }))];
}
