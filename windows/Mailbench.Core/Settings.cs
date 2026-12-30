using System.Text.Json;

namespace Mailbench;

public enum Appearance { Dark, Light, System }

public sealed class Settings
{
    public const int DefaultTimeout = 10;
    public Appearance Appearance { get; set; } = Appearance.Dark;
    public bool SaveHistory { get; set; }
    public int Timeout { get; set; } = DefaultTimeout;
    public string Ehlo { get; set; } = Inputs.DefaultEhlo;
    public string Selector { get; set; } = "";
    public string EnginePath { get; set; } = "";

    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Mailbench", "settings.json");

    /// <summary>Missing or damaged settings fall back to the defaults.</summary>
    public static Settings Load(string path)
    {
        try { return JsonSerializer.Deserialize<Settings>(File.ReadAllText(path)) ?? new(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return new(); }
    }
    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(this));
    }
}
