using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.Windows.Storage.Pickers;
using Windows.Graphics;
using Windows.System;

namespace Mailbench;

/// <summary>What keyboard shortcuts can ask of any screen.</summary>
internal interface IScreen
{
    void Start();
    void FocusTarget();
}

internal sealed partial class MainWindow : Window
{
    private const double CollapseBelow = 900;
    private readonly Workspace workspace = new();
    private readonly Grid root = new();
    private readonly NavigationView navigation = new()
    {
        IsSettingsVisible = false, IsBackButtonVisible = NavigationViewBackButtonVisible.Collapsed, IsPaneToggleButtonVisible = false,
        OpenPaneLength = 268, PaneDisplayMode = NavigationViewPaneDisplayMode.Left,
    };
    private readonly Dictionary<Tool, NavigationViewItem> items = [];
    private IScreen? screen;

    public MainWindow()
    {
        Title = "Mailbench";
        SystemBackdrop = new MicaBackdrop();
        ExtendsContentIntoTitleBar = true;
        var icon = Path.Combine(AppContext.BaseDirectory, "Mailbench.ico");
        AppWindow.SetIcon(icon);
        var titleBar = new TitleBar { Title = "Mailbench", IsPaneToggleButtonVisible = true, IconSource = new ImageIconSource { ImageSource = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(new Uri(icon)) } };
        titleBar.PaneToggleRequested += (_, _) => navigation.IsPaneOpen = !navigation.IsPaneOpen;

        foreach (var (title, tools) in ToolText.Groups)
        {
            navigation.MenuItems.Add(new NavigationViewItemHeader { Content = title });
            foreach (var tool in tools) navigation.MenuItems.Add(Item(tool));
        }
        navigation.FooterMenuItems.Add(Item(Tool.Settings));
        navigation.SelectionChanged += (_, e) => { if (e.SelectedItem is NavigationViewItem { Tag: Tool tool }) Show(tool); };

        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition());
        Grid.SetRow(navigation, 1);
        root.Children.Add(titleBar);
        root.Children.Add(navigation);
        root.SizeChanged += (_, e) =>
            navigation.PaneDisplayMode = e.NewSize.Width < CollapseBelow ? NavigationViewPaneDisplayMode.LeftMinimal : NavigationViewPaneDisplayMode.Left;
        Content = root;
        SetTitleBar(titleBar);

        Shortcut(VirtualKey.R, () => screen?.Start());
        Shortcut(VirtualKey.F5, () => screen?.Start(), VirtualKeyModifiers.None);
        Shortcut(VirtualKey.L, () => screen?.FocusTarget());
        Shortcut(VirtualKey.Escape, workspace.Cancel, VirtualKeyModifiers.None);
        Shortcut(VirtualKey.O, () =>
        {
            navigation.SelectedItem = items[Tool.Message];
            (screen as ToolPage)?.ChooseFile();
        });
        var ordered = ToolText.Groups.SelectMany(g => g.Tools).Take(9).ToArray();
        for (var i = 0; i < ordered.Length; i++)
        {
            var tool = ordered[i];
            Shortcut(VirtualKey.Number1 + i, () => navigation.SelectedItem = items[tool]);
        }

        ApplyAppearance();
        workspace.AppearanceChanged += ApplyAppearance;
        navigation.SelectedItem = items[Tool.Domain];
        root.Loaded += (_, _) =>
        {
            var scale = root.XamlRoot.RasterizationScale;
            var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
            AppWindow.Resize(new SizeInt32(Math.Min((int)(1300 * scale), area.Width), Math.Min((int)(830 * scale), area.Height)));
        };
    }

    private NavigationViewItem Item(Tool tool)
    {
        var label = Ui.Text(tool.Title());
        label.VerticalAlignment = VerticalAlignment.Center;
        var item = new NavigationViewItem { Tag = tool, Content = Ui.Across(12, Ui.Badge(tool), label) };
        AutomationProperties.SetName(item, tool.Title());
        return items[tool] = item;
    }
    private void Show(Tool tool)
    {
        FrameworkElement page = tool switch
        {
            Tool.History => new HistoryPage(this, workspace),
            Tool.Profiles => new ProfilesPage(this, workspace),
            Tool.Settings => new SettingsPage(this, workspace),
            _ => new ToolPage(this, workspace, tool),
        };
        screen = (IScreen)page;
        navigation.Content = page;
    }
    private void Shortcut(VirtualKey key, Action action, VirtualKeyModifiers modifiers = VirtualKeyModifiers.Control)
    {
        var accelerator = new KeyboardAccelerator { Key = key, Modifiers = modifiers };
        accelerator.Invoked += (_, e) => { e.Handled = true; action(); };
        root.KeyboardAccelerators.Add(accelerator);
        root.KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
    }
    private void ApplyAppearance()
    {
        (root.RequestedTheme, AppWindow.TitleBar.PreferredTheme) = workspace.Settings.Appearance switch
        {
            Appearance.Light => (ElementTheme.Light, TitleBarTheme.Light),
            Appearance.Dark => (ElementTheme.Dark, TitleBarTheme.Dark),
            _ => (ElementTheme.Default, TitleBarTheme.UseDefaultAppMode),
        };
    }

    // MARK: Dialogs

    private ContentDialog Dialog(string title, string message) => new()
    {
        XamlRoot = root.XamlRoot, RequestedTheme = root.RequestedTheme, Title = title, Content = Ui.Text(message),
    };
    public async Task<bool> Confirm(string title, string message, string action)
    {
        var dialog = Dialog(title, message);
        (dialog.PrimaryButtonText, dialog.CloseButtonText, dialog.DefaultButton) = (action, "Cancel", ContentDialogButton.Close);
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }
    public async Task Alert(string title, string message)
    {
        var dialog = Dialog(title, message);
        dialog.CloseButtonText = "OK";
        await dialog.ShowAsync();
    }
    public async Task<string?> OpenFile(string[] extensions)
    {
        var picker = new FileOpenPicker(AppWindow.Id);
        foreach (var extension in extensions) picker.FileTypeFilter.Add(extension);
        return (await picker.PickSingleFileAsync())?.Path;
    }
    public async Task<string?> SaveFile(string name, string type, string extension)
    {
        var picker = new FileSavePicker(AppWindow.Id) { SuggestedFileName = name, DefaultFileExtension = extension };
        picker.FileTypeChoices.Add(type, [extension]);
        return (await picker.PickSaveFileAsync())?.Path;
    }
}
