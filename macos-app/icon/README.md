# DPIShield app icon + menu bar glyph

Direction: **Split**: one shield cut in two. Mint on ink.

## What's here

```
DPIShield.icns                  drop-in icon for Contents/Resources
iconset/                        the same art as an .iconset (for Xcode or iconutil)
menu-bar/DPIShieldTemplate.pdf  18 x 18 pt vector template image
menu-bar/DPIShieldTemplate.png  18 px   (1x)
menu-bar/DPIShieldTemplate@2x.png  36 px
menu-bar/DPIShieldTemplate@3x.png  54 px
source/                         editable SVG: full icon, the three small-size
                                variants, and the glyph
```

## Icon

The .icns carries all eleven slots macOS reads (16 through 1024, including the
@2x slots). Corners are transparent and the body sits on the standard 824/1024
Apple grid, so it lines up with system icons in the Dock, Finder and About box.

In Xcode: select the app target, open `Assets.xcassets`, drop `iconset/` in as a
new "App Icon" set. For a build without an asset catalog: copy `DPIShield.icns`
into `Contents/Resources` and set `CFBundleIconFile` to `DPIShield` (no
extension).

## Menu bar

One template image, three scales. macOS tints it for light and dark menu bars
by itself, so there is no second asset and no dark-mode variant:

```swift
let image = NSImage(named: "DPIShieldTemplate")
image?.isTemplate = true
statusItem.button?.image = image
```

Use the PDF if you can. It stays sharp at any backing scale.

## Small sizes

Nothing was redrawn for small sizes. The only change is that the cut widens
20, 22, 24 and 32 px at 128, 64, 32 and 16, which is the minimum needed for the
seam to survive pixelation. At 16 px the two-tone mint does most of the work;
the seam only reinforces it.

The glyph uses a 1 pt cut: one clean pixel at 1x, two at 2x.
