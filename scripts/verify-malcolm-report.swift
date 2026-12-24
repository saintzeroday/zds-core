// Inspect a generated synthetic report with the platform PDF renderer.
// Usage: swift scripts/verify-malcolm-report.swift report.pdf NEW_OUTPUT_DIRECTORY
import AppKit
import Foundation
import PDFKit

guard CommandLine.arguments.count == 3,
      let document = PDFDocument(url: URL(fileURLWithPath: CommandLine.arguments[1])) else {
    fatalError("expected a readable synthetic PDF and a new output directory")
}
let text = document.string ?? ""
guard text.contains("Synthetic lab detection"), text.lowercased().contains("medium") else {
    fatalError("synthetic alert missing from report text")
}
let output = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
guard !FileManager.default.fileExists(atPath: output.path) else {
    fatalError("output directory already exists")
}
try FileManager.default.createDirectory(at: output, withIntermediateDirectories: false)
try text.write(to: output.appendingPathComponent("report-text.txt"), atomically: true, encoding: .utf8)
for index in 0..<document.pageCount {
    guard let page = document.page(at: index),
          let tiff = page.thumbnail(of: NSSize(width: 1500, height: 2000), for: .mediaBox).tiffRepresentation,
          let bitmap = NSBitmapImageRep(data: tiff),
          let png = bitmap.representation(using: .png, properties: [:]) else {
        fatalError("unable to render PDF page")
    }
    try png.write(to: output.appendingPathComponent("page-\(index + 1).png"), options: .withoutOverwriting)
}
print("{\"pdf_text\":\"passed\",\"synthetic_alert\":\"present\",\"pages_rendered\":\(document.pageCount)}")
