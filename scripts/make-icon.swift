// Draws the app icon. Usage: swift scripts/make-icon.swift macos/Resources/AppIcon.icns
import AppKit

func draw(_ s: CGFloat) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(s), pixelsHigh: Int(s), bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let scale = NSAffineTransform()
    scale.scale(by: s / 1024)
    scale.concat()
    let tile = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
    func color(_ hex: Int) -> NSColor {
        NSColor(srgbRed: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255, blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
    NSGraphicsContext.saveGraphicsState()
    tile.addClip()
    NSGradient(starting: color(0x4A4D52), ending: color(0x1E2023))!.draw(in: tile, angle: 90)
    NSGraphicsContext.restoreGraphicsState()
    NSColor.white.withAlphaComponent(0.14).setStroke()
    tile.lineWidth = 6
    tile.stroke()
    // A message, and the prompt that inspects it.
    NSColor.white.setStroke()
    let envelope = NSBezierPath(roundedRect: NSRect(x: 252, y: 336, width: 520, height: 372), xRadius: 54, yRadius: 54)
    envelope.lineWidth = 40
    envelope.stroke()
    let flap = NSBezierPath()
    flap.move(to: NSPoint(x: 276, y: 668))
    flap.line(to: NSPoint(x: 512, y: 492))
    flap.line(to: NSPoint(x: 748, y: 668))
    flap.lineWidth = 40
    flap.lineJoinStyle = .round
    flap.stroke()
    color(0x3D9BFF).setFill()
    NSBezierPath(roundedRect: NSRect(x: 592, y: 232, width: 208, height: 48), xRadius: 24, yRadius: 24).fill()
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}
let output = CommandLine.arguments[1]
let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".iconset")
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    try draw(CGFloat(size)).write(to: folder.appendingPathComponent("icon_\(size)x\(size).png"))
    try draw(CGFloat(size * 2)).write(to: folder.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
let tool = try Process.run(URL(fileURLWithPath: "/usr/bin/iconutil"), arguments: ["-c", "icns", folder.path, "-o", output])
tool.waitUntilExit()
try FileManager.default.removeItem(at: folder)
exit(tool.terminationStatus)
