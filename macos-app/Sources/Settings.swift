import Foundation
import AppKit

/// Runs `dpishield ui` (the browser based settings page) and remembers its
/// address so a second click re-opens the page instead of starting a second server.
@MainActor
final class SettingsLauncher: ObservableObject {
    static let shared = SettingsLauncher()

    /// Why the page did not open. Not for good: the panel shows it in the
    /// place of what the other buttons say ("Installed", where the report
    /// went), and it stayed there over all of it until the next Open Settings.
    @Published private(set) var lastError: String? {
        didSet {
            errorClear?.cancel()
            guard lastError != nil else { return }
            errorClear = Task { [weak self] in
                try? await Task.sleep(nanoseconds: 20 * 1_000_000_000)
                if !Task.isCancelled { self?.lastError = nil }
            }
        }
    }
    private var errorClear: Task<Void, Never>?
    private(set) var url: URL?
    private var process: Process?
    /// The program the page runs and its modification date when it started.
    private var started: (path: String, date: Date?)?
    private var buffer = ""
    private var terminateObserver: NSObjectProtocol?

    init() {
        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.shutdown() }
        }
    }

    static func findBinary() -> String? {
        let env = ProcessInfo.processInfo.environment
        var candidates: [String] = []
        if let b = env["AUTODPI_BIN"], !b.isEmpty { candidates.append(b) }
        candidates += [
            "/Library/Application Support/DPIShield/dpishield",
            "/usr/local/bin/dpishield",
            "/opt/homebrew/bin/dpishield",
            // A five-minute trial's copy (AppStore.startTrial), before any install.
            "/Library/Application Support/DPIShield/trial/dpishield",
        ]
        // Next to the .app (dist/DPIShield.app beside dist/dpishield) for dev builds.
        let appDir = (Bundle.main.bundlePath as NSString).deletingLastPathComponent
        candidates.append((appDir as NSString).appendingPathComponent("dpishield"))
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    var isRunning: Bool { process?.isRunning == true }

    private static func modified(_ path: String) -> Date? {
        let real = (path as NSString).resolvingSymlinksInPath
        return (try? FileManager.default.attributesOfItem(atPath: real))?[.modificationDate] as? Date
    }

    /// The program was replaced since the page started (the service was
    /// updated): the page still runs the old one, so it is closed; the next
    /// Open Settings starts the new one.
    func closeIfOutdated() {
        guard isRunning, let s = started, Self.modified(s.path) != s.date else { return }
        shutdown()
    }

    /// `extraArgs` exists for tests (`--no-open`).
    func open(extraArgs: [String] = []) {
        lastError = nil
        closeIfOutdated()
        if isRunning, let url {
            NSWorkspace.shared.open(url)
            return
        }
        if isRunning { return } // still starting: it opens the page itself, a second click would open another
        guard let bin = Self.findBinary() else {
            lastError = loc("dpishield bulunamadı (/usr/local/bin/dpishield)", "dpishield not found (/usr/local/bin/dpishield)")
            return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: bin)
        // The page stops by itself a few seconds after its tab is closed
        // (--idle: if no tab ever connects), with this app or after it (the
        // icon hidden); the next Open Settings starts it again.
        p.arguments = ["ui", "--idle", "10m"] + extraArgs
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        buffer = ""
        url = nil
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            let s = String(decoding: d, as: UTF8.self)
            Task { @MainActor in self?.consume(s) }
        }
        p.terminationHandler = { [weak self] proc in
            Task { @MainActor in
                guard let self, self.process === proc else { return }
                if proc.terminationReason == .exit, proc.terminationStatus != 0, self.url == nil {
                    let tail = self.buffer.trimmingCharacters(in: .whitespacesAndNewlines)
                    self.lastError = tail.isEmpty ? loc("Ayar sayfası başlatılamadı", "The settings page did not start") : tail
                }
                self.process = nil
                self.url = nil
            }
        }
        do {
            try p.run()
            process = p
            started = (bin, Self.modified(bin))
        } catch {
            lastError = loc("Başlatılamadı: \(error.localizedDescription)", "Did not start: \(error.localizedDescription)")
        }
    }

    private func consume(_ s: String) {
        buffer += s
        guard url == nil else { return }
        for line in buffer.split(separator: "\n") {
            if let r = line.range(of: "http://") ?? line.range(of: "https://") {
                let raw = String(line[r.lowerBound...]).trimmingCharacters(in: .whitespaces)
                if let u = URL(string: raw) { url = u; break }
            }
        }
    }

    func shutdown() {
        if let p = process, p.isRunning { p.terminate() }
        process = nil
    }

    /// The app leaves but the open page stays: it was started with --idle
    /// and stops by itself once nobody uses it.
    func detach() {
        process = nil
        url = nil
    }
}
