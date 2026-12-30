using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Mailbench;

public sealed class EngineException(string message) : Exception(message);

/// <summary>Runs the bundled mailbench command and decodes its JSON session.</summary>
public static class Engine
{
    public static string BuiltIn => Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "mailbench.exe" : "mailbench");

    /// <summary>The equivalent command, quoted for PowerShell.</summary>
    public static string CommandLine(IEnumerable<string> arguments) => string.Join(" ", arguments.Prepend("mailbench").Select(Quoted));
    private static string Quoted(string argument) =>
        argument.Length > 0 && argument[0] != '@' && argument.All(c => char.IsAsciiLetterOrDigit(c) || "-_./\\:@=".Contains(c))
            ? argument : "'" + argument.Replace("'", "''") + "'";

    /// <summary>Canceling the token stops the process.</summary>
    public static async Task<Session> Run(IEnumerable<string> arguments, string path, string? password = null, CancellationToken cancel = default)
    {
        if (path.Length == 0) path = BuiltIn;
        if (!File.Exists(path)) throw new EngineException($"The mailbench engine wasn’t found at {path}. Choose it in Settings.");
        var utf8 = new UTF8Encoding(false);
        var info = new ProcessStartInfo(path)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = utf8, StandardOutputEncoding = utf8, StandardErrorEncoding = utf8,
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.ArgumentList.Add("--json");
        cancel.ThrowIfCancellationRequested();
        using var process = Process.Start(info) ?? throw new EngineException("The engine couldn’t be started.");
        using var stop = cancel.Register(() => { try { process.Kill(true); } catch (InvalidOperationException) { } });
        // Drain both pipes while the engine runs, so a large report can't fill one and stall it.
        var output = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var errors = process.StandardError.ReadToEndAsync(CancellationToken.None);
        try
        {
            if (password is not null) await process.StandardInput.WriteAsync(password + "\n");
            process.StandardInput.Close();
        }
        catch (IOException) { } // The engine exited early; its own message explains why.
        var text = await output;
        var detail = (await errors).Trim();
        await process.WaitForExitAsync(CancellationToken.None);
        cancel.ThrowIfCancellationRequested();
        Session? session;
        try { session = JsonSerializer.Deserialize<Session>(text); }
        catch (JsonException) { throw new EngineException(detail.Length == 0 ? "The engine returned an unreadable result." : detail); }
        if (session is null) throw new EngineException("The engine returned an empty result.");
        if (session.SchemaVersion != 1) throw new EngineException($"This engine uses result format {session.SchemaVersion}, which this version of Mailbench can’t read.");
        return session;
    }
}
