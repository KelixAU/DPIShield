import AppKit
import CoreServices

/// Cloudflare WARP's own app. While DPIShield runs WARP as its last engine, the
/// service starts it when a site needs it, and nothing is to keep it running.
enum WarpApp {
    static let bundleID = "com.cloudflare.1dot1dot1dot1.macos"

    /// Takes WARP out of the apps opened at login, and closes the one that was
    /// opened that way. Without the login item nothing is closed: whoever has
    /// WARP open then opened it. The list is an old interface, but the only
    /// one that needs no permission to control System Events.
    static func noLogin() {
        guard let list = LSSharedFileListCreate(nil, kLSSharedFileListSessionLoginItems.takeUnretainedValue(), nil)?.takeRetainedValue(),
              let items = LSSharedFileListCopySnapshot(list, nil)?.takeRetainedValue() as? [LSSharedFileListItem]
        else { return }
        let quiet = UInt32(kLSSharedFileListNoUserInteraction | kLSSharedFileListDoNotMountVolumes)
        var found = false
        for item in items {
            guard let url = LSSharedFileListItemCopyResolvedURL(item, quiet, nil)?.takeRetainedValue() as URL?,
                  Bundle(url: url)?.bundleIdentifier == bundleID else { continue }
            if LSSharedFileListItemRemove(list, item) == noErr { found = true }
        }
        guard found else { return }
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: bundleID) { app.terminate() }
    }
}
