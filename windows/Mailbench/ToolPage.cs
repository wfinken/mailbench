using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.System;

namespace Mailbench;

/// <summary>Input and results for a single diagnostic.</summary>
internal sealed partial class ToolPage : Grid, IScreen
{
    private const double DetailWidth = 340, WideEnough = 820;
    private readonly MainWindow window;
    private readonly Workspace workspace;
    private readonly Tool tool;
    private readonly StackPanel content = Ui.Stack(12);
    private readonly Border target = new(), options = new(), results = new();
    private readonly ScrollViewer scroller, detailScroller;
    private readonly Border detailPane;
    private readonly ColumnDefinition detailColumn = new() { Width = new GridLength(0) };
    private readonly TextBlock command = Ui.Line("", "MonoSecondary");
    private readonly Button copy;
    private readonly Button run = new(), preview;
    private Control? field;
    private string pane = "Results";
    private int selected;

    private Inputs Inputs => workspace.Inputs;
    private Session? Session => workspace.OutcomeOf(tool)?.Session;

    public ToolPage(MainWindow window, Workspace workspace, Tool tool)
    {
        (this.window, this.workspace, this.tool) = (window, workspace, tool);
        content.Padding = new Thickness(24, 22, 24, 24);
        content.Children.Add(Ui.Stack(2, Heading(tool.Title()), Ui.Text(tool.Explanation(), "Secondary")));
        content.Children.Add(target);
        content.Children.Add(options);
        content.Children.Add(results);
        scroller = new ScrollViewer { Content = content };
        detailScroller = new ScrollViewer { Padding = new Thickness(20, 22, 20, 22) };
        detailPane = new Border { Child = Ui.Columns(0, (1, new Border { Style = Ui.Style("Divider") }), (-1, detailScroller)) };

        run.Click += (_, _) => { if (workspace.Running == tool) workspace.Cancel(); else Start(); };
        preview = Ui.Button("Preview", "\uE890", async () => await workspace.Run(tool, dryRun: true));
        copy = new Button { Content = Ui.Icon("\uE8C8", 14), Style = Ui.Style("SubtleButtonStyle") };
        copy.Click += (_, _) => Ui.Copy(command.Text);
        AutomationProperties.SetName(copy, "Copy command");
        ToolTipService.SetToolTip(copy, "Copy command");
        command.VerticalAlignment = VerticalAlignment.Center;
        AutomationProperties.SetAutomationId(command, "Command");
        var prompt = Ui.Text(">", "MonoSecondary");
        prompt.VerticalAlignment = VerticalAlignment.Center;
        var commandBar = Ui.Columns(10, (0, prompt), (-1, command), (0, copy));
        commandBar.Padding = new Thickness(18, 4, 10, 4);

        RowDefinitions.Add(new RowDefinition());
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        ColumnDefinitions.Add(new ColumnDefinition());
        ColumnDefinitions.Add(detailColumn);
        SetColumn(detailPane, 1);
        var bottom = Ui.Stack(0, Ui.Divider(), commandBar);
        SetRow(bottom, 1);
        SetColumnSpan(bottom, 2);
        Children.Add(scroller);
        Children.Add(detailPane);
        Children.Add(bottom);

        ShowTarget();
        ShowOptions();
        selected = Session?.Focus ?? 0;
        ShowResults();
        workspace.RunChanged += OnRunChanged;
        Unloaded += (_, _) => workspace.RunChanged -= OnRunChanged;
        SizeChanged += (_, e) => { if (e.NewSize.Width >= WideEnough != e.PreviousSize.Width >= WideEnough) ShowDetail(); };
        Loaded += (_, _) => FocusTarget();
        AllowDrop = true;
        DragOver += (_, e) => { if (Inputs.UsesFile(tool) && e.DataView.Contains(StandardDataFormats.StorageItems)) e.AcceptedOperation = DataPackageOperation.Copy; };
        Drop += async (_, e) =>
        {
            if (!Inputs.UsesFile(tool) || !e.DataView.Contains(StandardDataFormats.StorageItems)) return;
            if ((await e.DataView.GetStorageItemsAsync()).OfType<StorageFile>().FirstOrDefault() is not { } first) return;
            // With two files to fill, a drop goes to the first empty one, and two at once fill both.
            var paths = (await e.DataView.GetStorageItemsAsync()).OfType<StorageFile>().Select(f => f.Path).ToArray();
            if (tool == Tool.Compare && paths.Length > 1) { Inputs.After = paths[1]; ShowOptions(); }
            else if (tool == Tool.Compare && Inputs.File is not null) { Inputs.After = first.Path; ShowOptions(); Changed(); return; }
            UseFile(first.Path);
        };
    }

    public static TextBlock Heading(string text)
    {
        var heading = Ui.Text(text, "TitleTextBlockStyle");
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        return heading;
    }

    public void FocusTarget() => field?.Focus(FocusState.Programmatic);

    /// <summary>The primary action. Sending mail and probing a server always ask first.</summary>
    public async void Start()
    {
        if (!workspace.CanRun(tool)) return;
        if (tool == Tool.Send && !await window.Confirm("Send this test message?", $"One message will be sent to {Inputs.Recipient.Trim()} through {Inputs.Host.Trim()}.", "Send")) return;
        if (tool == Tool.Probe && !await window.Confirm("Are you allowed to test this server?", $"These checks can look like an attack to {Inputs.Host.Trim()}. Only continue if you run it or have permission.", "Yes, run the checks")) return;
        await workspace.Run(tool);
    }

    public async void ChooseFile()
    {
        if (await window.OpenFile(tool == Tool.Reports ? [".xml", ".gz", ".zip", ".json", ".eml", "*"] : [".eml", ".msg", ".mbox", ".txt", "*"]) is { } path) UseFile(path);
    }
    private void UseFile(string path)
    {
        if (tool == Tool.Reports) Inputs.Report = path; else Inputs.File = path;
        ShowTarget();
        Changed();
    }

    // MARK: Target

    private void ShowTarget()
    {
        FrameworkElement input;
        if (Inputs.UsesFile(tool))
        {
            var choose = new Button
            {
                HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left,
                Content = Ui.Across(9, Ui.Icon("\uE8E5", 14), Ui.Line(Inputs.FileFor(tool) is { } file ? Path.GetFileName(file) : tool switch { Tool.Reports => "Choose or drop a report", Tool.Compare => "Choose or drop the message as sent", _ => "Choose or drop an .eml or .msg file" }, "Mono")),
            };
            choose.Click += (_, _) => ChooseFile();
            AutomationProperties.SetName(choose, "Choose message");
            field = choose;
            input = choose;
        }
        else
        {
            var (name, value, hint, set) = tool switch
            {
                Tool.Smtp or Tool.Tls or Tool.Send or Tool.Probe => ("Server", Inputs.Host, "mail.example.com:25", (Action<string>)(v => Inputs.Host = v)),
                Tool.Reputation => ("IP address or domain", Inputs.Lookup, "192.0.2.20 or example.com", v => Inputs.Lookup = v),
                Tool.Bounce => ("Error", Inputs.Failure, "550 5.7.26 …", v => Inputs.Failure = v),
                Tool.Listen => ("Port", Inputs.Port, "2525", v => Inputs.Port = v),
                Tool.Ptr => ("IP address", Inputs.Ip, "192.0.2.20", v => Inputs.Ip = v),
                _ => ("Domain", Inputs.Domain, "example.com", v => Inputs.Domain = v),
            };
            var box = Ui.Field(value, hint, v => { set(v); Changed(); });
            box.Width = double.NaN;
            box.KeyDown += (_, e) => { if (e.Key == VirtualKey.Enter) { e.Handled = true; Start(); } };
            AutomationProperties.SetName(box, name);
            field = box;
            box.Padding = new Thickness(36, 7, 6, 4);
            var icon = Ui.Icon("\uE774", 14);
            (icon.HorizontalAlignment, icon.VerticalAlignment, icon.Margin, icon.IsHitTestVisible) = (HorizontalAlignment.Left, VerticalAlignment.Center, new Thickness(12, 0, 0, 0), false);
            var framed = new Grid();
            framed.Children.Add(box);
            framed.Children.Add(icon);
            input = framed;
        }
        (run.Parent as Grid)?.Children.Clear();
        target.Child = tool == Tool.Send ? Ui.Columns(8, (-1, input), (0, preview), (0, run)) : Ui.Columns(8, (-1, input), (0, run));
        Changed();
    }

    /// <summary>One button starts and stops, so keyboard focus stays put when a run begins or ends.</summary>
    private void ShowRunButton()
    {
        var working = workspace.Running == tool;
        var (label, glyph) = working ? ("Stop", "\uE71A") : tool == Tool.Send ? ("Send", "\uE724") : ("Run", "\uE768");
        run.Style = Ui.Style(working ? "DefaultButtonStyle" : "AccentButtonStyle");
        run.Content = Ui.Across(8, Ui.Icon(glyph, 14), new TextBlock { Text = label });
        run.IsEnabled = working || workspace.CanRun(tool);
        AutomationProperties.SetName(run, label);
    }

    /// <summary>Updates what depends on the form's values.</summary>
    private void Changed()
    {
        var arguments = Inputs.Arguments(tool);
        command.Text = Engine.CommandLine(arguments ?? []);
        copy.IsEnabled = arguments is not null;
        preview.IsEnabled = workspace.CanRun(tool);
        ShowRunButton();
    }

    // MARK: Options

    private TextBox Option(string value, string hint, Action<string> set) => Ui.Field(value, hint, v => { set(v); Changed(); });
    private (string, FrameworkElement) Selector() => ("DKIM selector", Option(Inputs.Selector, tool == Tool.Dkim ? "empty tries common names" : "optional", v => Inputs.Selector = v));
    private (string, FrameworkElement) SendingIp() => ("Sending IP", Option(Inputs.Ip, tool is Tool.Domain or Tool.Spf ? "optional" : "required", v => Inputs.Ip = v));
    private (string, FrameworkElement) Ehlo() => ("EHLO name", Option(Inputs.Ehlo, Inputs.DefaultEhlo, v => Inputs.Ehlo = v));
    private (string, FrameworkElement) SecurityChoice()
    {
        var box = Ui.Choice(Inputs.SecurityTitles, (int)Inputs.Security, i => { Inputs.Security = (Security)i; Changed(); });
        ToolTipService.SetToolTip(box, "Automatic uses implicit TLS on port 465 and requires STARTTLS on other ports.");
        return ("Security", box);
    }
    private (string, FrameworkElement)[] Envelope() => [SendingIp(), ("Envelope sender", Option(Inputs.Sender, "required", v => Inputs.Sender = v)), Ehlo()];

    private void ShowOptions()
    {
        var panel = Ui.Stack(12);
        void Add(params (string, FrameworkElement)[] rows) => panel.Children.Add(Ui.Options(rows));
        if (tool is Tool.Dkim or Tool.Dmarc)
            panel.Children.Add(Results.Tabs(["Published Record", "Received Message"], Inputs.FromMessage ? "Received Message" : "Published Record", name =>
            {
                var message = name == "Received Message";
                if (Inputs.FromMessage == message) return;
                Inputs.FromMessage = message;
                ShowOptions();
                ShowTarget();
            }));
        switch (tool)
        {
            case Tool.Domain:
                Add(Selector(), SendingIp(), ("SMTP server", Option(Inputs.Host, "optional", v => Inputs.Host = v)));
                break;
            case Tool.Dns:
                Add(("Record type", Ui.Choice(Inputs.RecordTypes, Array.IndexOf(Inputs.RecordTypes, Inputs.RecordType), i => { Inputs.RecordType = Inputs.RecordTypes[i]; Changed(); })),
                    ("Resolver", Option(Inputs.Resolver, "system", v => Inputs.Resolver = v)),
                    ("Use TCP", Ui.Switch(Inputs.Tcp, v => { Inputs.Tcp = v; Changed(); })));
                break;
            case Tool.Spf:
                Add(SendingIp());
                break;
            case Tool.Dkim when !Inputs.FromMessage:
                Add(Selector());
                break;
            case Tool.Dmarc when Inputs.FromMessage:
                Add(Envelope());
                break;
            case Tool.Smtp or Tool.Tls:
                Add(SecurityChoice(), Ehlo());
                break;
            case Tool.Message:
                (string, FrameworkElement) authenticate = ("Authenticate sender", Ui.Switch(Inputs.Authenticate, v => { Inputs.Authenticate = v; ShowOptions(); Changed(); }));
                (string, FrameworkElement) keys = ("Look up DKIM keys", Ui.Switch(Inputs.CheckKeys, v => { Inputs.CheckKeys = v; Changed(); }));
                Add(Inputs.Authenticate ? [authenticate, .. Envelope()] : [keys, authenticate]);
                break;
            case Tool.Mx:
                Add(("Connect to servers", Ui.Switch(Inputs.Connect, v => { Inputs.Connect = v; Changed(); })));
                break;
            case Tool.Reputation:
                Add(("Resolver", Option(Inputs.Resolver, "system", v => Inputs.Resolver = v)));
                break;
            case Tool.Compare:
                Add(("Received copy", Ui.Button(Inputs.After is { } after ? Path.GetFileName(after) : "Choose…", "\uE8E5", async () =>
                {
                    if (await window.OpenFile([".eml", ".msg", ".txt", "*"]) is not { } path) return;
                    Inputs.After = path;
                    ShowOptions();
                    Changed();
                })));
                break;
            case Tool.Listen:
                Add(("Behavior", Ui.Choice([.. Inputs.Behaviors.Select(b => b.Title)], Array.FindIndex(Inputs.Behaviors, b => b.Value == Inputs.Behavior), i => { Inputs.Behavior = Inputs.Behaviors[i].Value; Changed(); })),
                    ("Offer sign-in", Ui.Switch(Inputs.SignIn, v => { Inputs.SignIn = v; Changed(); })));
                break;
            case Tool.Probe:
                Add(("Its mail domain", Option(Inputs.Domain, "optional", v => Inputs.Domain = v)), ("Test mailbox", Option(Inputs.Mailbox, "optional, for the smuggling check", v => Inputs.Mailbox = v)),
                    ("Outside address", Option(Inputs.RelayTo, "probe@example.net", v => Inputs.RelayTo = v)), SecurityChoice(), Ehlo());
                break;
            case Tool.Records:
                Add(("Sending IPs", Option(Inputs.Senders, "192.0.2.1, 198.51.100.0/24", v => Inputs.Senders = v)), ("Mail services", Option(Inputs.Services, "_spf.google.com", v => Inputs.Services = v)),
                    ("MX servers send", Ui.Switch(Inputs.UsesMx, v => { Inputs.UsesMx = v; Changed(); })),
                    ("DMARC policy", Ui.Choice([.. Inputs.Policies.Select(p => p.Title)], Array.FindIndex(Inputs.Policies, p => p.Value == Inputs.Policy), i => { Inputs.Policy = Inputs.Policies[i].Value; Changed(); })),
                    ("Send reports to", Option(Inputs.ReportTo, "optional", v => Inputs.ReportTo = v)), ("MTA-STS servers", Option(Inputs.PolicyHosts, "optional, mx.example.com", v => Inputs.PolicyHosts = v)));
                break;
            case Tool.Send:
                var body = Option(Inputs.Body, "", v => Inputs.Body = v.Replace("\r\n", "\n").Replace('\r', '\n'));
                (body.AcceptsReturn, body.TextWrapping, body.Width, body.Height) = (true, TextWrapping.Wrap, double.NaN, 100);
                Add(("From", Option(Inputs.Sender, "sender@example.com", v => Inputs.Sender = v)), ("To", Option(Inputs.Recipient, "recipient@example.com", v => Inputs.Recipient = v)),
                    ("Subject", Option(Inputs.Subject, "", v => Inputs.Subject = v)), ("Message", body));
                (string, FrameworkElement) swaks = ("Send with Swaks", Ui.Switch(Inputs.Swaks, v => { Inputs.Swaks = v; ShowOptions(); Changed(); }));
                (string, FrameworkElement) format = ("Format", Ui.Choice(["Plain Text", "HTML"], Inputs.Html ? 1 : 0, i => { Inputs.Html = i == 1; Changed(); }));
                Add(Inputs.Swaks ? [SecurityChoice(), Ehlo(), swaks] : [SecurityChoice(), Ehlo(), swaks, format]);
                if (!Inputs.Swaks) Add(("User name", Option(Inputs.Username, "optional", v => Inputs.Username = v)), ("Password", Password()));
                break;
        }
        options.Child = panel;
        options.Visibility = panel.Children.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private StackPanel Password()
    {
        var box = new PasswordBox { Password = Inputs.Password, PlaceholderText = "optional", Width = 330 };
        box.PasswordChanged += (_, _) => Inputs.Password = box.Password;
        AutomationProperties.SetName(box, "Password");
        var menu = new MenuFlyout();
        void Item(string text, Action action)
        {
            var item = new MenuFlyoutItem { Text = text };
            item.Click += async (_, _) =>
            {
                try { action(); }
                catch (Exception e) { await window.Alert("Credential Manager couldn’t do that", e.Message); }
            };
            menu.Items.Add(item);
        }
        Item("Use saved password", () => box.Password = Credentials.Load(Inputs) ?? throw new EngineException("No password is saved for this server and user name."));
        Item("Save password", () =>
        {
            if (!Inputs.UsesPassword || Inputs.Password.Length == 0) throw new EngineException("Enter a user name and password first.");
            Credentials.Save(Inputs);
        });
        menu.Items.Add(new MenuFlyoutSeparator());
        Item("Remove saved password", () => { Credentials.Remove(Inputs); box.Password = ""; });
        var saved = new DropDownButton { Content = "Credential Manager", Flyout = menu };
        var row = Ui.Across(8, box, saved);
        AutomationProperties.SetName(row, "Password");
        return row;
    }

    // MARK: Results

    private void OnRunChanged()
    {
        Changed();
        if (workspace.Running is not null) { if (workspace.Running == tool) ShowResults(); return; }
        selected = Session?.Focus ?? 0;
        if (pane == "Transcript" && Session?.Transcript.Length is null or 0) pane = "Results";
        ShowResults();
        if (tool == Tool.Send && Session is not null)
        {
            // The compose form is tall enough to push its results out of view.
            UpdateLayout();
            results.StartBringIntoView(new BringIntoViewOptions { VerticalAlignmentRatio = 0, AnimationDesired = true });
        }
    }

    private void ShowResults()
    {
        if (workspace.Running == tool)
        {
            var progress = new ProgressBar { IsIndeterminate = true };
            results.Child = tool == Tool.Listen
                ? Ui.Stack(12, progress, Ui.Banner(InfoBarSeverity.Informational, "Waiting for mail", $"Send a message to 127.0.0.1 port {Inputs.Port.Trim()} without encryption. This stops after one message or five minutes."))
                : progress;
        }
        else if (workspace.OutcomeOf(tool) is { Error: { } error })
        {
            results.Child = Ui.Banner(InfoBarSeverity.Error, "Couldn’t finish", error);
        }
        else if (Session is { } session)
        {
            string[] names = session.Transcript.Length > 0 ? ["Results", "Transcript", "JSON"] : ["Results", "JSON"];
            var body = new Border();
            var trailing = new Border { VerticalAlignment = VerticalAlignment.Center };
            void Show(string name)
            {
                pane = name;
                trailing.Child = name == "JSON" ? Ui.Button("Copy", "\uE8C8", () => Ui.Copy(session.ToJson())) : Ui.Text(session.Tally, "Secondary");
                body.Child = name switch
                {
                    "Transcript" => Results.Transcript(session.Transcript),
                    "JSON" => Ui.Card(Ui.Text(session.ToJson(), "Mono", selectable: true)),
                    _ when session.Findings.Length > 1 => Results.Cards(session, selected, index => { selected = index; ShowDetail(); }),
                    _ => Results.Detail(session.Findings[0]),
                };
            }
            Show(names.Contains(pane) ? pane : "Results");
            results.Child = Ui.Stack(8, Ui.Columns(12, (-1, Results.Tabs(names, pane, Show)), (0, trailing)), body);
        }
        else
        {
            results.Child = null;
        }
        ShowDetail();
    }

    /// <summary>Shows the selected finding beside the results, or below them when the window is narrow.</summary>
    private void ShowDetail()
    {
        content.Children.Remove(inline);
        inline.Child = null;
        detailScroller.Content = null;
        var show = workspace.Running != tool && Session is { Findings.Length: > 1 };
        var beside = show && ActualWidth >= WideEnough;
        detailColumn.Width = new GridLength(beside ? DetailWidth : 0);
        detailPane.Visibility = beside ? Visibility.Visible : Visibility.Collapsed;
        if (!show) return;
        var detail = Results.Detail(Session!.Findings[selected]);
        if (beside) { detailScroller.Content = detail; return; }
        inline.Child = detail;
        content.Children.Add(inline);
    }
    private readonly Border inline = new();
}
