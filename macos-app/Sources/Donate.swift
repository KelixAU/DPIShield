import SwiftUI
import AppKit
import CoreImage

/// Where DPIShield can be supported. The same as internal/donate (Go);
/// a test there keeps them the same. An address not set yet says "Soon".
enum Donate {
    static let repo = "https://github.com/KelixAU/DPIShield"
    /// Where DPIShield itself can be supported. Empty until there is a page:
    /// the panel shows a link only when it is set.
    static let mine = ""
    /// DPIShield's own Bitcoin address, for the work on this side of the
    /// project. Separate from `btc` above, which is the AutoDPI author's.
    static let mineBTC = "bc1qmqpttj5elqpzp2gwnunx73yv5tgtkmsrm3yyay"
    static let sponsors = "https://github.com/sponsors/Shuushi0"
    static let btc = "bc1q6pz0swjw3s9usvad8e5lc8vaqvecjf5lqltmxl"
    static let usdt = "TQMT9wZdSivLBZ9Yp1K45c95um2bqSCBDS"

    struct Coin: Identifiable {
        let name: String
        let address: String
        var id: String { name }
    }

    static var coins: [Coin] {
        [Coin(name: loc("BTC · Bitcoin ağı", "BTC · Bitcoin network"), address: btc),
         Coin(name: "USDT · TRON (TRC-20)", address: usdt)]
    }

    /// The address's QR code, black on white with a quiet zone, drawn by
    /// macOS (the pages' codes come from the same generator,
    /// macos-app/tools/make-qr.swift).
    @MainActor static func qr(_ address: String) -> NSImage? {
        if let img = drawn[address] { return img } // the view asks again at every poll
        guard let gen = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        gen.setValue(address.data(using: .utf8), forKey: "inputMessage")
        gen.setValue("M", forKey: "inputCorrectionLevel")
        guard let img = gen.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let cg = CIContext().createCGImage(img, from: img.extent) else { return nil }
        let image = NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
        drawn[address] = image
        return image
    }

    @MainActor private static var drawn: [String: NSImage] = [:]
}

/// What the footer's cup shows, in the tabs' place: GitHub Sponsors and the
/// crypto addresses, or one address's QR code.
struct CoffeePane: View {
    private let qrFor = State<Donate.Coin?>(initialValue: nil)

    var body: some View {
        if let coin = qrFor.wrappedValue {
            QRView(coin: coin) { qrFor.wrappedValue = nil }
        } else {
            list
        }
    }

    private var list: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(loc("DPIShield, AutoDPI üzerine kurulu ve ikisi de ücretsiz kalacak. Aşağıdaki bağlantılar AutoDPI'nın yazarına aittir; destek olmak isterseniz yeri burası.",
                     "DPIShield is built on AutoDPI, and both stay free. The links below belong to AutoDPI's author: this is where you can support him."))
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button {
                    // Only the page: the card asks all the same, so a press
                    // by mistake does not end it.
                    if let u = URL(string: Donate.repo) { NSWorkspace.shared.open(u) }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "star.fill").foregroundStyle(Color.orange)
                        Text(loc("Yıldızla", "Star"))
                    }
                    .font(.system(size: 12, weight: .semibold))
                    .padding(.horizontal, 12).padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.orange.opacity(0.16)))
                }
                .buttonStyle(.plain)
                .help(loc("GitHub sayfası tarayıcıda açılır; sağ üstteki Star düğmesine basın", "The GitHub page opens in the browser; press Star at the top right"))
                Button {
                    if let u = URL(string: Donate.sponsors) { NSWorkspace.shared.open(u) }
                } label: {
                    Label(loc("GitHub Sponsors'ta destek ol", "Sponsor on GitHub"), systemImage: "heart.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .padding(.horizontal, 12).padding(.vertical, 7)
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(Color.pink)
                        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.pink.opacity(0.14)))
                }
                .buttonStyle(.plain)
                .help(loc("GitHub Sponsors sayfası tarayıcıda açılır", "The GitHub Sponsors page opens in the browser"))
            }

            if !Donate.mineBTC.isEmpty || !Donate.mine.isEmpty {
                Divider().opacity(0.5)
                Text(verbatim: "DPIShield")
                    .font(.system(size: 11, weight: .semibold))
                if !Donate.mineBTC.isEmpty {
                    CoinRow(coin: Donate.Coin(name: loc("BTC · Bitcoin ağı", "BTC · Bitcoin network"), address: Donate.mineBTC)) {
                        qrFor.wrappedValue = Donate.Coin(name: loc("BTC · Bitcoin ağı", "BTC · Bitcoin network"), address: Donate.mineBTC)
                    }
                }
                if !Donate.mine.isEmpty, let u = URL(string: Donate.mine) {
                    Button { NSWorkspace.shared.open(u) } label: {
                        Label(loc("DPIShield'i destekle", "Support DPIShield"), systemImage: "heart.fill")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .buttonStyle(.plain)
                }
            }

            let coins = Donate.coins
            VStack(spacing: 0) {
                ForEach(Array(coins.enumerated()), id: \.element.id) { i, c in
                    CoinRow(coin: c) { qrFor.wrappedValue = c }
                    if i < coins.count - 1 { Divider().opacity(0.5) }
                }
            }
            Text(loc("Başka bir ağdan gönderilen para kaybolur.", "Coins sent over another network are lost."))
                .font(.system(size: 10.5))
                .foregroundStyle(.secondary)
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct CoinRow: View {
    var coin: Donate.Coin
    var showQR: () -> Void
    private let copied = State(initialValue: false)

    var body: some View {
        HStack(spacing: 6) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: coin.name).font(.system(size: 12, weight: .medium))
                // One line, shortened in the middle as the wallets do; the
                // whole of it is in the tooltip, the QR view and Copy.
                Text(verbatim: coin.address.isEmpty ? loc("Yakında", "Soon") : coin.address)
                    .font(.system(size: 10.5, design: coin.address.isEmpty ? .default : .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(coin.address)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !coin.address.isEmpty { buttons }
        }
        .padding(.vertical, 6)
    }

    @ViewBuilder private var buttons: some View {
        Button(action: showQR) {
            Image(systemName: "qrcode")
                .font(.system(size: 11, weight: .semibold))
                .padding(.horizontal, 7).padding(.vertical, 4)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.primary.opacity(0.08)))
        }
        .buttonStyle(.plain)
        .help(loc("QR kodu göster", "Show the QR code"))
        .accessibilityLabel(loc("QR kodu göster: ", "Show the QR code: ") + coin.name)
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(coin.address, forType: .string)
            copied.wrappedValue = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) { copied.wrappedValue = false }
        } label: {
            Label(copied.wrappedValue ? loc("Kopyalandı", "Copied") : loc("Kopyala", "Copy"), systemImage: "doc.on.doc")
                .font(.system(size: 11, weight: .semibold))
                .padding(.horizontal, 9).padding(.vertical, 4)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.primary.opacity(0.08)))
        }
        .buttonStyle(.plain)
        .accessibilityLabel((copied.wrappedValue ? loc("Kopyalandı: ", "Copied: ") : loc("Kopyala: ", "Copy: ")) + coin.name)
    }
}

struct QRView: View {
    var coin: Donate.Coin
    var back: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            if let img = Donate.qr(coin.address) {
                Image(nsImage: img)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: 152, height: 152)
                    .padding(8)
                    .background(Color.white) // a light quiet zone in the dark theme too
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: coin.name).font(.system(size: 12, weight: .semibold))
                Text(verbatim: coin.address)
                    .font(.system(size: 10.5, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Text(loc("Telefonunuzdaki cüzdanla okutun.", "Scan it with the wallet on your phone."))
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Spacer(minLength: 0)
                HStack {
                    Spacer()
                    Button(loc("Geri", "Back"), action: back)
                        .font(.system(size: 11, weight: .semibold))
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }
}
