using Microsoft.UI;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI;

namespace Mailbench;

/// <summary>Small building blocks shared by every screen.</summary>
internal static class Ui
{
    public static Style Style(string key) => (Style)Application.Current.Resources[key];

    public static TextBlock Text(string text, string style = "Body", bool selectable = false) =>
        new() { Text = text, Style = Style(style), IsTextSelectionEnabled = selectable };

    /// <summary>One line, shortened with an ellipsis.</summary>
    public static TextBlock Line(string text, string style = "Body")
    {
        var block = Text(text, style);
        block.TextWrapping = TextWrapping.NoWrap;
        block.TextTrimming = TextTrimming.CharacterEllipsis;
        return block;
    }

    public static StackPanel Stack(double spacing, params UIElement[] children)
    {
        var panel = new StackPanel { Spacing = spacing };
        foreach (var child in children) panel.Children.Add(child);
        return panel;
    }
    public static StackPanel Across(double spacing, params UIElement[] children)
    {
        var panel = Stack(spacing, children);
        panel.Orientation = Orientation.Horizontal;
        return panel;
    }
    /// <summary>One row of columns. A width of 0 means "size to content"; negative means "share what's left".</summary>
    public static Grid Columns(double spacing, params (double Width, FrameworkElement Child)[] columns)
    {
        var grid = new Grid { ColumnSpacing = spacing };
        for (var i = 0; i < columns.Length; i++)
        {
            var (width, child) = columns[i];
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = width == 0 ? GridLength.Auto : width < 0 ? new GridLength(-width, GridUnitType.Star) : new GridLength(width) });
            Grid.SetColumn(child, i);
            grid.Children.Add(child);
        }
        return grid;
    }

    public static Border Card(UIElement child, double padding = 14) => new() { Style = Style("Card"), Padding = new Thickness(padding), Child = child };
    public static Border Divider() => new() { Style = Style("Divider"), Height = 1 };

    /// <summary>A titled card.</summary>
    public static Border Panel(string title, UIElement content, FrameworkElement? trailing = null)
    {
        var name = Text(title, "Strong");
        name.VerticalAlignment = VerticalAlignment.Center;
        var heading = Columns(12, (-1, name), (0, trailing ?? new Grid()));
        return Card(Stack(8, heading, content));
    }

    /// <summary>Label and value lines separated by hairlines.</summary>
    public static StackPanel Facts(IEnumerable<(string Label, string Value)> rows)
    {
        var panel = new StackPanel();
        foreach (var (label, value) in rows)
        {
            panel.Children.Add(Divider());
            var row = Columns(12, (110, Text(label, "Secondary")), (-1, Text(value, "Mono", selectable: true)));
            row.Padding = new Thickness(0, 7, 0, 7);
            panel.Children.Add(row);
        }
        return panel;
    }

    /// <summary>Setting rows in one card, separated by hairlines.</summary>
    public static Border Options(params (string Label, FrameworkElement Control)[] rows)
    {
        var panel = new StackPanel();
        foreach (var (label, control) in rows)
        {
            if (panel.Children.Count > 0) panel.Children.Add(Divider());
            if (AutomationProperties.GetName(control).Length == 0) AutomationProperties.SetName(control, label);
            var caption = Text(label);
            caption.VerticalAlignment = VerticalAlignment.Center;
            control.HorizontalAlignment = control is TextBox { AcceptsReturn: true } ? HorizontalAlignment.Stretch : HorizontalAlignment.Left;
            var row = Columns(12, (130, caption), (-1, control));
            row.Padding = new Thickness(14, 6, 14, 6);
            panel.Children.Add(row);
        }
        return Card(panel, 0);
    }

    public static FontIcon Icon(string glyph, double size = 16) => new() { Glyph = glyph, FontSize = size };

    /// <summary>A white symbol on a colored rounded square.</summary>
    public static Border Badge(Tool tool, double size = 22, bool muted = false)
    {
        var icon = Icon(tool.Glyph(), size * 0.56);
        icon.Foreground = new SolidColorBrush(Colors.White);
        var badge = new Border
        {
            Width = size, Height = size, CornerRadius = new CornerRadius(size * 0.2), VerticalAlignment = VerticalAlignment.Center,
            Background = new SolidColorBrush(muted ? Gray : tool.Tint()), Child = icon,
        };
        AutomationProperties.SetAccessibilityView(badge, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        return badge;
    }
    private static readonly Color Gray = Color.FromArgb(255, 112, 112, 112);
    private static Color Tint(this Tool tool) => tool switch
    {
        Tool.Domain or Tool.Policies or Tool.Reputation or Tool.Reports or Tool.Message or Tool.Compare or Tool.Bounce or Tool.Scrub => Color.FromArgb(255, 47, 120, 242),
        Tool.Smtp or Tool.Tls or Tool.Send or Tool.Listen or Tool.Probe => Color.FromArgb(255, 18, 144, 159),
        Tool.Spf or Tool.Dkim or Tool.Dmarc or Tool.Records => Color.FromArgb(255, 148, 84, 228),
        Tool.Dns or Tool.Mx or Tool.Ptr => Color.FromArgb(255, 207, 111, 19),
        _ => Gray,
    };
    private static string Glyph(this Tool tool) => tool switch
    {
        Tool.Domain => "\uE9D5",
        Tool.Policies => "\uE8A5",
        Tool.Reputation => "\uE8E1",
        Tool.Reports => "\uE9F9",
        Tool.Compare => "\uE8AB",
        Tool.Bounce => "\uE783",
        Tool.Scrub => "\uED1A",
        Tool.Listen => "\uE704",
        Tool.Probe => "\uEBE8",
        Tool.Records => "\uE90F",
        Tool.Message => "\uE715",
        Tool.Smtp => "\uE968",
        Tool.Tls => "\uE72E",
        Tool.Send => "\uE724",
        Tool.Spf => "\uEA18",
        Tool.Dkim => "\uE8D7",
        Tool.Dmarc => "\uE83D",
        Tool.Dns => "\uE721",
        Tool.Mx => "\uE896",
        Tool.Ptr => "\uE7A7",
        Tool.History => "\uE81C",
        Tool.Profiles => "\uE779",
        _ => "\uE713",
    };

    public static FontIcon StatusIcon(Status status, double size = 14)
    {
        var (glyph, style) = status switch
        {
            Status.Pass => ("\uEC61", "PassIcon"),
            Status.Warn => ("\uE814", "WarnIcon"),
            Status.Fail or Status.Error => ("\uEB90", "FailIcon"),
            Status.Info => ("\uF167", "InfoIcon"),
            _ => ("\uECC9", "SkipIcon"),
        };
        var icon = Icon(glyph, size);
        icon.Style = Style(style);
        icon.VerticalAlignment = VerticalAlignment.Center;
        AutomationProperties.SetName(icon, status.Title());
        return icon;
    }

    public static Button Button(string label, string glyph, Action action, bool accent = false)
    {
        var button = new Button { Content = Across(8, Icon(glyph, 14), new TextBlock { Text = label }) };
        if (accent) button.Style = Style("AccentButtonStyle");
        button.Click += (_, _) => action();
        AutomationProperties.SetName(button, label);
        return button;
    }

    public static TextBox Field(string value, string placeholder, Action<string> changed)
    {
        var box = new TextBox
        {
            Text = value, PlaceholderText = placeholder, Width = 330, IsSpellCheckEnabled = false,
            FontFamily = new FontFamily("Consolas"), FontSize = 13, Padding = new Thickness(10, 7, 6, 4),
        };
        box.TextChanged += (_, _) => changed(box.Text);
        return box;
    }
    public static ComboBox Choice(string[] options, int selected, Action<int> changed)
    {
        var box = new ComboBox { ItemsSource = options, SelectedIndex = selected, MinWidth = 150 };
        box.SelectionChanged += (_, _) => { if (box.SelectedIndex >= 0) changed(box.SelectedIndex); };
        return box;
    }
    public static ToggleSwitch Switch(bool value, Action<bool> changed)
    {
        var toggle = new ToggleSwitch { IsOn = value };
        toggle.Toggled += (_, _) => changed(toggle.IsOn);
        return toggle;
    }

    public static InfoBar Banner(InfoBarSeverity severity, string title, string message, string detail = "") => new()
    {
        IsOpen = true, IsClosable = false, Severity = severity, Title = title, Message = message,
        Content = detail.Length == 0 ? null : new TextBlock { Text = detail, TextWrapping = TextWrapping.Wrap, Opacity = 0.8, Margin = new Thickness(0, 0, 0, 14) },
    };

    public static StackPanel Empty(string title, string message, params UIElement[] actions)
    {
        var panel = Stack(8, [Text(title, "SubtitleTextBlockStyle"), Text(message, "Secondary"), .. actions]);
        panel.MaxWidth = 380;
        panel.HorizontalAlignment = HorizontalAlignment.Center;
        panel.VerticalAlignment = VerticalAlignment.Center;
        foreach (var child in panel.Children.OfType<FrameworkElement>()) child.HorizontalAlignment = HorizontalAlignment.Center;
        foreach (var child in panel.Children.OfType<TextBlock>()) child.TextAlignment = TextAlignment.Center;
        return panel;
    }

    public static void Copy(string text)
    {
        var package = new DataPackage();
        package.SetText(text);
        Clipboard.SetContent(package);
    }
}
