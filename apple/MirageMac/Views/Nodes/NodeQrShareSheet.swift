import AppKit
import CoreImage
import SwiftUI

/// Crisp QR code share sheet using native `CIQRCodeGenerator` with nearest-neighbor scaling.
/// Never logs or prints raw URI credentials.
struct NodeQrShareSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    let node: NodeItem
    @State private var copiedFeedback = false

    private static let ciContext = CIContext()

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)
        let qrImage = generateQrImage(from: node.uri)

        VStack(spacing: 14) {
            VStack(spacing: 4) {
                Text("Share Node QR Code")
                    .font(.title3.weight(.semibold))
                    .foregroundColor(palette.ink)
                Text(node.displayName)
                    .font(.callout)
                    .foregroundColor(palette.inkSecondary)
                    .lineLimit(1)
            }

            if let image = qrImage {
                // Solid white padded frame guarantees reliable scanning in Dark Mode
                Image(nsImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 220, height: 220)
                    .padding(14)
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(Color.white)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .strokeBorder(palette.cardStroke, lineWidth: 1)
                    )

                Text("Scan with Mirage on another device, or copy the link below.")
                    .font(.caption)
                    .foregroundColor(palette.inkSecondary)
                    .multilineTextAlignment(.center)
            } else {
                Text("This node URI could not be encoded as a QR code. Copy the link directly instead.")
                    .font(.callout)
                    .foregroundColor(palette.error)
                    .multilineTextAlignment(.center)
                    .padding(.vertical, 20)
            }

            HStack {
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(node.uri, forType: .string)
                    copiedFeedback = true
                } label: {
                    Label(copiedFeedback ? "Copied" : "Copy Link", systemImage: copiedFeedback ? "checkmark" : "doc.on.doc")
                }
                .buttonStyle(.bordered)

                Spacer()

                Button("Close") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(palette.primary)
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 340)
    }

    private func generateQrImage(from text: String) -> NSImage? {
        guard let data = text.data(using: .utf8), !data.isEmpty else { return nil }
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        // Nearest-neighbor integer upscaling for crisp module edges
        let transformed = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = Self.ciContext.createCGImage(transformed, from: transformed.extent) else {
            return nil
        }
        return NSImage(cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height))
    }
}
