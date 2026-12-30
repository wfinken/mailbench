using System.Text.Json;

namespace Mailbench;

/// <summary>What the last run of a tool produced.</summary>
internal sealed record Outcome(Session? Session, string? Error);

/// <summary>State shared by the screens. Everything here runs on the interface thread.</summary>
internal sealed class Workspace
{
    private static readonly string SettingsPath = Settings.DefaultPath;
    private readonly Dictionary<Tool, Outcome> outcomes = [];
    private CancellationTokenSource? cancel;

    public Settings Settings { get; } = Settings.Load(SettingsPath);
    public Inputs Inputs { get; }
    public Tool? Running { get; private set; }
    /// <summary>A run started or finished.</summary>
    public event Action? RunChanged;
    public event Action? AppearanceChanged;

    public Workspace() => Inputs = new Inputs { Ehlo = Settings.Ehlo, Selector = Settings.Selector };

    public Outcome? OutcomeOf(Tool tool) => outcomes.GetValueOrDefault(tool);
    public bool CanRun(Tool tool) => Running is null && Inputs.Arguments(tool) is not null;

    public void SaveSettings(bool appearance = false)
    {
        Settings.Save(SettingsPath);
        if (appearance) AppearanceChanged?.Invoke();
    }

    public Task Run(Tool tool, bool dryRun = false)
    {
        var password = tool == Tool.Send && Inputs.UsesPassword && !dryRun ? Inputs.Password : null;
        return Inputs.Arguments(tool, dryRun) is { } arguments ? Run(tool, arguments, password) : Task.CompletedTask;
    }
    public Task Run(Profile profile) => Run(Tool.Profiles, ["check", "--profile", profile.Name], null);

    private async Task Run(Tool tool, string[] arguments, string? password)
    {
        if (Running is not null) return;
        if (Settings.Timeout != Settings.DefaultTimeout) arguments = [.. arguments, "--timeout", Settings.Timeout.ToString()];
        if (Settings.SaveHistory) arguments = [.. arguments, "--save"];
        Running = tool;
        outcomes.Remove(tool);
        RunChanged?.Invoke();
        using var source = cancel = new CancellationTokenSource();
        try
        {
            outcomes[tool] = new Outcome(await Engine.Run(arguments, Settings.EnginePath, password, source.Token), null);
        }
        catch (OperationCanceledException)
        {
            outcomes[tool] = new Outcome(null, tool == Tool.Send ? "Canceled. A message the server already accepted can’t be recalled." : "Canceled.");
        }
        catch (Exception e) when (e is EngineException or IOException or System.ComponentModel.Win32Exception)
        {
            outcomes[tool] = new Outcome(null, e.Message);
        }
        cancel = null;
        Running = null;
        RunChanged?.Invoke();
    }
    public void Cancel() => cancel?.Cancel();

    /// <summary>Runs a local engine command and returns its first finding's evidence.</summary>
    public async Task<JsonElement> Local(params string[] arguments)
    {
        var session = await Engine.Run(arguments, Settings.EnginePath);
        if (session.Findings.FirstOrDefault(f => f.Status == Status.Error) is { } failure) throw new EngineException(failure.Summary);
        return session.Findings[0].Evidence;
    }
    public async Task<Session[]> History() => (await Local("history", "list")).At("sessions").Deserialize<Session[]>() ?? [];
    public async Task<Profile[]> Profiles() =>
        [.. ((await Local("profile", "list")).At("profiles").Deserialize<Profile[]>() ?? []).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)];
}
