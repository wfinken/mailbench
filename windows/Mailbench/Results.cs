using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Mailbench;

/// <summary>Draws sessions and findings.</summary>
internal static class Results
{
    public static InfoBarSeverity Severity(Status status) => status switch
    {
        Status.Pass => InfoBarSeverity.Success,
        Status.Warn => InfoBarSeverity.Warning,
        Status.Fail or Status.Error => InfoBarSeverity.Error,
        _ => InfoBarSeverity.Informational,
    };

    /// <summary>Selectable cards, in as many columns as fit.</summary>
    public static Grid Cards(Session session, int selected, Action<int> select)
    {
        var grid = new Grid { ColumnSpacing = 8, RowSpacing = 8 };
        var cards = session.Findings.Select((finding, index) =>
        {
            var title = Ui.Across(7, Ui.Text(finding.Title, "Strong"), Ui.StatusIcon(finding.Status));
            var card = new Button
            {
                Style = Ui.Style(index == selected ? "SelectedCardButton" : "CardButton"),
                Content = Ui.Columns(12, (0, Ui.Badge(finding.Tool, 32, finding.Status == Status.Skip)), (-1, Ui.Stack(0, title, Ui.Line(finding.Summary, "Caption")))),
            };
            AutomationProperties.SetName(card, $"{finding.Title}, {finding.Status.Title()}, {finding.Summary}");
            ToolTipService.SetToolTip(card, finding.Summary);
            card.Click += (_, _) =>
            {
                foreach (var other in grid.Children.OfType<Button>()) other.Style = Ui.Style(other == card ? "SelectedCardButton" : "CardButton");
                select(index);
            };
            return card;
        }).ToArray();
        foreach (var card in cards) grid.Children.Add(card);
        void Arrange(int columns)
        {
            if (grid.ColumnDefinitions.Count == columns) return;
            grid.ColumnDefinitions.Clear();
            grid.RowDefinitions.Clear();
            for (var i = 0; i < columns; i++) grid.ColumnDefinitions.Add(new ColumnDefinition());
            for (var i = 0; i < cards.Length; i++)
            {
                if (i % columns == 0) grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                Grid.SetColumn(cards[i], i % columns);
                Grid.SetRow(cards[i], i / columns);
            }
        }
        Arrange(2);
        grid.SizeChanged += (_, e) => Arrange(Math.Clamp((int)(e.NewSize.Width / 270), 1, 3));
        return grid;
    }

    /// <summary>Everything known about one finding.</summary>
    public static StackPanel Detail(Finding finding, FrameworkElement? actions = null)
    {
        var evidence = finding.Evidence;
        var target = finding.DurationMs > 0 ? $"{finding.Target}  ·  {finding.DurationMs} ms" : finding.Target;
        var heading = Ui.Columns(12, (0, Ui.Badge(finding.Tool, 36)),
            (-1, Ui.Stack(0, Ui.Line(finding.Title, "SubtitleTextBlockStyle"), Ui.Line(target, "MonoSecondary"))), (0, actions ?? new Grid()));
        var panel = Ui.Stack(12, heading, Ui.Banner(Severity(finding.Status), finding.Status.Title(), finding.Summary, string.Join("\n", finding.NextSteps)));
        void Add(string title, UIElement content, FrameworkElement? trailing = null) => panel.Children.Add(Ui.Panel(title, content, trailing));

        if (Facts.RecordText(finding) is { Length: > 0 } record) Add("Record", Ui.Text(record, "Mono", selectable: true));
        var records = Facts.Records(finding);
        if (records.Length > 0)
        {
            var list = new StackPanel();
            foreach (var row in records)
            {
                list.Children.Add(Ui.Divider());
                var value = Ui.Stack(0, Ui.Text(row.Value, "Mono", selectable: true));
                if (row.Detail.Length > 0) value.Children.Add(Ui.Text(row.Detail, "MonoSecondary", selectable: true));
                var line = Ui.Columns(12, (56, Ui.Text(row.Tag, "MonoAccent")), (-1, value));
                line.Padding = new Thickness(0, 7, 0, 7);
                list.Children.Add(line);
            }
            Add("Records", list);
        }
        if (Facts.Policy(finding) is { Length: > 0 } policy) Add("Policy", Ui.Facts(policy));
        if (evidence.At("tls") is { ValueKind: JsonValueKind.Object } tls)
        {
            var trusted = tls.At("verified").IsTrue();
            Add("Certificate", Ui.Facts(Facts.Certificate(tls)), Ui.Text(trusted ? "Trusted" : "Not verified", trusted ? "Good" : "Caution"));
        }
        if (Facts.Capabilities(finding) is { Length: > 0 } capabilities) Add("Capabilities", Ui.Text(string.Join("\n", capabilities), "Mono", selectable: true));
        if (Facts.Details(finding) is { Length: > 0 } details) Add("Details", Ui.Facts(details));
        foreach (var key in new[] { "command", "message", "output", "stdout", "stderr" })
            if (evidence.At(key).Text() is { Length: > 0 } text) Add(char.ToUpperInvariant(key[0]) + key[1..], Ui.Text(text, "Mono", selectable: true));
        if (evidence.At("headers").Items() is { Length: > 0 } headers) Add("Headers", Ui.Facts(headers.Select(h => (h.At("name").Text(), h.At("value").Text()))));
        return panel;
    }

    public static Border Transcript(JsonElement[] events)
    {
        var lines = new StackPanel { Spacing = 2 };
        void Show(string direction)
        {
            lines.Children.Clear();
            foreach (var item in events)
            {
                var from = item.At("direction").Text();
                if (direction != "All" && !from.Equals(direction, StringComparison.OrdinalIgnoreCase)) continue;
                var (mark, style) = from switch { "client" => ("›", "MonoAccent"), "server" => ("‹", "Mono"), "tls" => ("✓", "MonoGood"), _ => ("·", "MonoSecondary") };
                var time = Ui.Text(item.At("elapsed_ms").Text(), "MonoSecondary");
                time.TextAlignment = TextAlignment.Right;
                lines.Children.Add(Ui.Columns(10, (40, time), (12, Ui.Text(mark, style)), (-1, Ui.Text(item.At("text").Text(), style, selectable: true))));
            }
        }
        Show("All");
        return Ui.Panel("Transcript", lines, Tabs(["All", "Client", "Server"], "All", Show));
    }

    public static SelectorBar Tabs(string[] names, string selected, Action<string> changed)
    {
        var bar = new SelectorBar { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(-12, 0, -12, 0) };
        foreach (var name in names) bar.Items.Add(new SelectorBarItem { Text = name, IsSelected = name == selected });
        bar.SelectionChanged += (_, _) => { if (bar.SelectedItem is { } item) changed(item.Text); };
        return bar;
    }

    /// <summary>A whole session in one column, for screens without a separate details pane.</summary>
    public static StackPanel Column(Session session, FrameworkElement? actions = null)
    {
        var panel = Ui.Stack(12);
        if (session.Findings.Length == 0) return panel;
        var detail = new Border { Child = Detail(session.Findings[session.Focus], session.Findings.Length == 1 ? actions : null) };
        if (session.Findings.Length > 1)
        {
            panel.Children.Add(Ui.Columns(12, (0, Ui.Badge(Tool.Domain, 36)),
                (-1, Ui.Stack(0, Ui.Line(session.Target, "SubtitleTextBlockStyle"), Ui.Line(session.Tally, "Secondary"))), (0, actions ?? new Grid())));
            panel.Children.Add(Cards(session, session.Focus, index => detail.Child = Detail(session.Findings[index])));
        }
        panel.Children.Add(detail);
        if (session.Transcript.Length > 0) panel.Children.Add(Transcript(session.Transcript));
        return panel;
    }
}
