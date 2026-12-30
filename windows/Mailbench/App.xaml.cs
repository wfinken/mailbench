using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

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
            window = new Window
            {
                Title = "Mailbench",
                SystemBackdrop = new MicaBackdrop(),
                Content = new Button { Content = "Hello from WinUI 3", HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center },
            };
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
