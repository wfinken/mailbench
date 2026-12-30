import SwiftUI

enum Metrics {
    static let radius: CGFloat = 10
    static let gap: CGFloat = 14
}

/// Badge colors, deep enough for a white symbol in light and dark mode.
extension Color {
    static let badgeBlue = Color(red: 0.18, green: 0.47, blue: 0.95)
    static let badgeTeal = Color(red: 0.07, green: 0.58, blue: 0.65)
    static let badgePurple = Color(red: 0.58, green: 0.33, blue: 0.90)
    static let badgeOrange = Color(red: 0.85, green: 0.46, blue: 0.08)
    static let badgeGray = Color(white: 0.45)
}

extension Tool {
    var tint: Color {
        switch self {
        case .domain, .policies, .reputation, .reports, .message, .compare, .bounce, .scrub: return .badgeBlue
        case .smtp, .tls, .send, .listen, .probe: return .badgeTeal
        case .spf, .dkim, .dmarc, .records: return .badgePurple
        case .dns, .mx, .ptr: return .badgeOrange
        case .history, .profiles: return .badgeGray
        }
    }
}

extension Finding {
    var tint: Color {
        switch test.split(separator: ".").first {
        case "spf", "dkim", "dmarc", "arc", "records": return .badgePurple
        case "mx", "ptr", "dns": return .badgeOrange
        case "smtp", "swaks", "listen", "probe": return .badgeTeal
        default: return .badgeBlue
        }
    }
    var symbol: String {
        switch test {
        case "mx": return Tool.mx.symbol
        case "ptr": return Tool.ptr.symbol
        case "dns": return Tool.dns.symbol
        case "blocklists": return Tool.reputation.symbol
        case "network", "tls-rpt", "mta-sts": return Tool.policies.symbol
        case "registration": return "calendar"
        case "dane": return Tool.tls.symbol
        case "bimi": return "photo"
        case "mail-apps": return "gearshape.2"
        case "message.path": return "point.topleft.down.to.point.bottomright.curvepath"
        case "message.safety": return "exclamationmark.shield"
        case "message.bulk": return "megaphone"
        case "message.scrub": return Tool.scrub.symbol
        case "message.protection": return "lock.doc"
        case "arc": return "link"
        case "bounce": return Tool.bounce.symbol
        case "records": return Tool.records.symbol
        case let name where name.hasPrefix("compare"): return Tool.compare.symbol
        case let name where name.hasPrefix("report."): return Tool.reports.symbol
        case let name where name.hasPrefix("listen"): return Tool.listen.symbol
        case let name where name.hasPrefix("probe"): return Tool.probe.symbol
        case "spf", "spf.dns", "spf.tree": return Tool.spf.symbol
        case "dkim.dns", "dkim.verify", "dkim.explain", "dkim.discover": return Tool.dkim.symbol
        case "dmarc.dns", "dmarc.evaluate": return Tool.dmarc.symbol
        case "smtp": return Tool.smtp.symbol
        case "delivery", "swaks", "swaks.command": return Tool.send.symbol
        default: return "envelope"
        }
    }
}

extension Status {
    var color: Color {
        switch self {
        case .pass: return .green
        case .warn: return .orange
        case .fail, .error: return .red
        case .info: return .blue
        case .skip: return .gray
        }
    }
}

/// A white symbol on a colored rounded square.
struct Badge: View {
    let symbol: String
    let tint: Color
    var size: CGFloat = 22
    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.5, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(tint.gradient, in: RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
            .accessibilityHidden(true)
    }
}

struct StatusTag: View {
    let status: Status
    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: status.symbol)
            Text(status.title)
        }
        .font(.callout.weight(.medium))
        .foregroundStyle(status.color)
    }
}

extension View {
    func panel(highlight: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: Metrics.radius, style: .continuous)
        return background(highlight.map { AnyShapeStyle($0.opacity(0.16)) } ?? AnyShapeStyle(.primary.opacity(0.05)), in: shape)
            .overlay { shape.strokeBorder(highlight?.opacity(0.6) ?? .primary.opacity(0.08)) }
    }
}

/// A titled group with an icon, used for inputs and evidence alike.
struct Panel<Content: View, Trailing: View>: View {
    let title: String
    let symbol: String
    let tint: Color
    @ViewBuilder var content: Content
    @ViewBuilder var trailing: Trailing
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 9) {
                Image(systemName: symbol).font(.system(size: 11, weight: .semibold)).foregroundStyle(tint)
                    .frame(width: 22, height: 22)
                    .background(tint.opacity(0.18), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .accessibilityHidden(true)
                Text(title).font(.headline)
                Spacer(minLength: 8)
                trailing
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panel()
    }
}
extension Panel where Trailing == EmptyView {
    init(_ title: String, symbol: String, tint: Color, @ViewBuilder content: () -> Content) {
        self.init(title: title, symbol: symbol, tint: tint, content: content, trailing: { EmptyView() })
    }
}

/// Label and value lines separated by hairlines.
struct FactRows: View {
    let rows: [(label: String, value: String)]
    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                if index > 0 { Divider() }
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(row.label).foregroundStyle(.secondary).frame(width: 116, alignment: .leading)
                    Text(row.value).font(.callout.monospaced()).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.vertical, 7)
            }
        }
    }
}

struct CodeText: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.callout.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Wraps its children onto as many lines as they need.
struct Flow: Layout {
    var spacing: CGFloat = 6
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? 400
        return CGSize(width: width, height: place(subviews, width: width).height)
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (view, point) in zip(subviews, place(subviews, width: bounds.width).points) {
            view.place(at: CGPoint(x: bounds.minX + point.x, y: bounds.minY + point.y), proposal: .unspecified)
        }
    }
    private func place(_ subviews: Subviews, width: CGFloat) -> (points: [CGPoint], height: CGFloat) {
        var points: [CGPoint] = [], x: CGFloat = 0, y: CGFloat = 0, line: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width { x = 0; y += line + spacing; line = 0 }
            points.append(CGPoint(x: x, y: y))
            x += size.width + spacing
            line = max(line, size.height)
        }
        return (points, y + line)
    }
}
