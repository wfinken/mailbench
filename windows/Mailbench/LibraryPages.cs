using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Mailbench;

internal sealed partial class HistoryPage : Grid, IScreen
{
    private readonly MainWindow window;
    private readonly Workspace workspace;
    private readonly ListView list = new() { SelectionMode = ListViewSelectionMode.Extended };
    private readonly AutoSuggestBox filter = new() { PlaceholderText = "Filter targets", QueryIcon = new SymbolIcon(Symbol.Find) };
    private readonly ScrollViewer detail = new() { Padding = new Thickness(24, 22, 24, 22) };
    private Session[] sessions = [];

    public HistoryPage(MainWindow window, Workspace workspace)
    {
        (this.window, this.workspace) = (window, workspace);
        AutomationProperties.SetName(list, "Saved tests");
        AutomationProperties.SetName(filter, "Filter targets");
        filter.TextChanged += (_, _) => Fill();
        list.SelectionChanged += (_, _) => ShowSelection();
        Loaded += async (_, _) => await Load();
    }
    public void Start() { }
    public void FocusTarget() => filter.Focus(FocusState.Programmatic);

    private async Task Load()
    {
        try { sessions = await workspace.History(); }
        catch (Exception e) { await window.Alert("History couldn’t be read", e.Message); }
        Children.Clear();
        ColumnDefinitions.Clear();
        if (sessions.Length == 0)
        {
            var on = workspace.Settings.SaveHistory;
            Children.Add(Ui.Empty("No saved tests",
                on ? "Tests you run will appear here." : "Turn on history to keep results on this PC. They can include server addresses and message headers.",
                on ? [] : [Ui.Button("Turn on history", "\uE81C", async () => { workspace.Settings.SaveHistory = true; workspace.SaveSettings(); await Load(); }, accent: true)]));
            return;
        }
        var top = Ui.Stack(12, ToolPage.Heading("History"), filter);
        top.Padding = new Thickness(20, 22, 16, 10);
        var side = new Grid();
        side.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        side.RowDefinitions.Add(new RowDefinition());
        SetRow(list, 1);
        (list.Parent as Grid)?.Children.Clear();
        (filter.Parent as StackPanel)?.Children.Clear();
        top = Ui.Stack(12, ToolPage.Heading("History"), filter);
        top.Padding = new Thickness(20, 22, 16, 10);
        side.Children.Add(top);
        side.Children.Add(list);
        (detail.Parent as Grid)?.Children.Clear();
        Children.Add(Ui.Columns(0, (300, side), (1, new Border { Style = Ui.Style("Divider") }), (-1, detail)));
        Fill();
    }
    private void Fill()
    {
        list.Items.Clear();
        foreach (var session in sessions.Where(s => s.Target.Contains(filter.Text.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            var row = Ui.Columns(11, (0, Ui.Badge(session.Tool)),
                (-1, Ui.Stack(0, Ui.Line(session.Target), Ui.Line(session.Timestamp.ToLocalTime().ToString("MMM d, h:mm tt"), "Caption"))), (0, Ui.StatusIcon(session.Worst)));
            var item = new ListViewItem { Content = row, Tag = session, HorizontalContentAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(12, 7, 14, 7) };
            AutomationProperties.SetName(item, $"{session.Target}, {session.Tally}");
            list.Items.Add(item);
        }
        if (list.Items.Count > 0) list.SelectedIndex = 0; else ShowSelection();
    }
    private void ShowSelection()
    {
        var chosen = list.SelectedItems.OfType<ListViewItem>().Select(i => (Session)i.Tag).ToArray();
        var delete = Ui.Button("Delete", "\uE74D", async () => await Delete(chosen));
        if (chosen.Length != 1)
        {
            detail.Content = chosen.Length == 0 ? Ui.Empty("No test selected", "Select a test to view its results.") : Ui.Empty($"{chosen.Length} tests selected", "Select one test to view its results.", delete);
            return;
        }
        var formats = new MenuFlyout();
        foreach (var (title, format, extension) in new[] { ("HTML", "html", ".html"), ("Markdown", "markdown", ".md"), ("JSON", "json", ".json") })
        {
            var item = new MenuFlyoutItem { Text = title };
            item.Click += async (_, _) =>
            {
                if (await window.SaveFile("Mailbench Report", title, extension) is not { } path) return;
                try { await workspace.Local("report", chosen[0].Id, "--format", format, "--output", path); }
                catch (Exception e) { await window.Alert("The report couldn’t be saved", e.Message); }
            };
            formats.Items.Add(item);
        }
        var export = new DropDownButton { Content = "Export", Flyout = formats };
        ToolTipService.SetToolTip(export, "Reports include raw evidence. Review them before sharing.");
        var actions = Ui.Across(8, export, delete);
        actions.VerticalAlignment = VerticalAlignment.Center;
        detail.Content = Results.Column(chosen[0], actions);
        detail.ChangeView(null, 0, null, true);
    }
    private async Task Delete(Session[] chosen)
    {
        if (!await window.Confirm(chosen.Length == 1 ? "Delete this test?" : $"Delete {chosen.Length} tests?", "You can’t undo this action.", "Delete")) return;
        try { foreach (var session in chosen) await workspace.Local("history", "delete", session.Id); }
        catch (Exception e) { await window.Alert("The test couldn’t be deleted", e.Message); }
        await Load();
    }
}

internal sealed partial class ProfilesPage : Grid, IScreen
{
    private readonly MainWindow window;
    private readonly Workspace workspace;
    private readonly StackPanel content = Ui.Stack(12);
    private readonly Border results = new();
    private Profile[] profiles = [];

    public ProfilesPage(MainWindow window, Workspace workspace)
    {
        (this.window, this.workspace) = (window, workspace);
        content.Padding = new Thickness(24, 22, 24, 24);
        workspace.RunChanged += ShowResults;
        Unloaded += (_, _) => workspace.RunChanged -= ShowResults;
        Loaded += async (_, _) => await Load();
    }
    public void Start() { }
    public void FocusTarget() { }

    private async Task Load()
    {
        try { profiles = await workspace.Profiles(); }
        catch (Exception e) { await window.Alert("Profiles couldn’t be read", e.Message); }
        Children.Clear();
        var import = Ui.Button("Import", "\uE710", async () => await Import());
        if (profiles.Length == 0)
        {
            Children.Add(Ui.Empty("No profiles", "A profile stores a domain and its mail server settings in a TOML file.", import));
            return;
        }
        content.Children.Clear();
        content.Children.Add(Ui.Columns(12, (-1, ToolPage.Heading("Profiles")), (0, import)));
        foreach (var profile in profiles)
        {
            var check = Ui.Button("Run", "\uE768", async () => await workspace.Run(profile));
            AutomationProperties.SetName(check, $"Run {profile.Name}");
            content.Children.Add(Ui.Card(Ui.Columns(12, (0, Ui.Badge(Tool.Smtp, 32)),
                (-1, Ui.Stack(0, Ui.Text(profile.Name, "Strong"), Ui.Line($"{profile.Domain} through {profile.Server}", "MonoSecondary"))), (0, check)), 12));
        }
        content.Children.Add(results);
        ShowResults();
        Children.Add(new ScrollViewer { Content = content });
    }
    private void ShowResults()
    {
        if (workspace.Running == Tool.Profiles) results.Child = Ui.Stack(8, new ProgressBar { IsIndeterminate = true }, Ui.Button("Stop", "\uE71A", workspace.Cancel));
        else if (workspace.OutcomeOf(Tool.Profiles) is not { } outcome) results.Child = null;
        else if (outcome.Session is { } session) results.Child = Results.Column(session);
        else results.Child = Ui.Banner(InfoBarSeverity.Error, "Couldn’t finish", outcome.Error ?? "");
    }
    private async Task Import()
    {
        if (await window.OpenFile([".toml"]) is not { } path) return;
        try { await workspace.Local("profile", "import", path); }
        catch (Exception e) { await window.Alert("The profile couldn’t be imported", e.Message); }
        await Load();
    }
}

internal sealed partial class SettingsPage : Grid, IScreen
{
    public SettingsPage(MainWindow window, Workspace workspace)
    {
        var settings = workspace.Settings;
        var engine = Ui.Line(settings.EnginePath.Length == 0 ? "Built in" : settings.EnginePath, "Mono");
        engine.VerticalAlignment = VerticalAlignment.Center;
        engine.MaxWidth = 330;
        var components = new Border();
        async void Check()
        {
            try
            {
                var session = await Engine.Run(["doctor"], settings.EnginePath);
                components.Child = Ui.Facts(session.Findings.Select(f => (f.Title, f.Evidence.At("config").Text() is { Length: > 0 } folder ? folder : f.Summary)));
            }
            catch (Exception e) { components.Child = Ui.Banner(InfoBarSeverity.Error, "The engine couldn’t run", e.Message); }
        }
        void UseEngine(string path)
        {
            settings.EnginePath = path;
            workspace.SaveSettings();
            engine.Text = path.Length == 0 ? "Built in" : path;
            Check();
        }
        var timeout = new NumberBox { Value = settings.Timeout, Minimum = 5, Maximum = 120, SmallChange = 5, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline, Width = 150 };
        timeout.ValueChanged += (_, e) =>
        {
            if (double.IsNaN(e.NewValue)) { timeout.Value = Settings.DefaultTimeout; return; }
            settings.Timeout = (int)e.NewValue;
            workspace.SaveSettings();
        };
        var content = Ui.Stack(12,
            ToolPage.Heading("Settings"),
            Ui.Options(("Appearance", Ui.Choice(["Dark", "Light", "Use system setting"], (int)settings.Appearance, i => { settings.Appearance = (Appearance)i; workspace.SaveSettings(appearance: true); })),
                ("Save history", Ui.Switch(settings.SaveHistory, v => { settings.SaveHistory = v; workspace.SaveSettings(); }))),
            Ui.Text("History stays on this PC. It can include server addresses and message headers.", "Caption"),
            Ui.Text("Defaults", "Strong"),
            Ui.Options(("Timeout (seconds)", timeout),
                ("EHLO name", Ui.Field(settings.Ehlo, Inputs.DefaultEhlo, v => { settings.Ehlo = v; workspace.SaveSettings(); })),
                ("DKIM selector", Ui.Field(settings.Selector, "none", v => { settings.Selector = v; workspace.SaveSettings(); }))),
            Ui.Text("Names apply the next time you open Mailbench.", "Caption"),
            Ui.Text("Engine", "Strong"),
            Ui.Options(("Program", Ui.Across(8, engine,
                Ui.Button("Choose", "\uE8E5", async () => { if (await window.OpenFile([".exe"]) is { } path) UseEngine(path); }),
                Ui.Button("Use built-in", "\uE7A7", () => UseEngine(""))))),
            Ui.Panel("Components", components));
        content.Padding = new Thickness(24, 22, 24, 24);
        content.MaxWidth = 900;
        Children.Add(new ScrollViewer { Content = content });
        Check();
    }
    public void Start() { }
    public void FocusTarget() { }
}
