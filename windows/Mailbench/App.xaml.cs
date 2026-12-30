using Microsoft.UI.Xaml;

namespace Mailbench;

public sealed partial class App : Application
{
    private Window? window;

    public App()
    {
        UnhandledException += (_, e) => Log(e.Exception);
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            window = new MainWindow();
            window.Activate();
        }
        catch (Exception e)
        {
            Log(e);
            throw;
        }
    }

    private static void Log(Exception e)
    {
        var folder = Path.GetDirectoryName(Settings.DefaultPath)!;
        Directory.CreateDirectory(folder);
        File.AppendAllText(Path.Combine(folder, "errors.log"), $"{DateTimeOffset.Now:O} {e}\n");
    }
}
