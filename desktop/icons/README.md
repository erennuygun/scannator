# Scannator icon

The master PNG is an original asset generated with the built-in imagegen tool. The design uses a radar lens and turquoise orbital arcs on a dark macOS-style tile. It is not the Electron logo.

- `scannator.png`: 1024px RGBA master, used in the README and desktop window.
- `scannator.icns`: macOS application icon with standard 16–1024px representations.
- `scannator.ico`: Windows application icon with 16, 32, 48, 64, 128 and 256px representations.

The generated source was normalized to 1024px and converted using macOS `sips`/`iconutil`; the ICO contains PNG representations. The imagegen prompt was:

```text
Use case: logo-brand. Create one finished macOS application icon for Scannator, a web security review tool. The user likes the dark navy and luminous turquoise orbital visual language of the default Electron desktop icon. Make an original scanner/radar emblem in that broad style, not a letter monogram and not a copy of the Electron logo. A deep midnight-blue rounded-square macOS icon tile, a bright aqua central optical lens / scanning focus with two elegant sweeping orbital arcs and a small signal node. Simple recognizable silhouette, balanced clean geometric curves, subtle glass-and-metal depth, restrained cyan highlights, premium native Mac appearance. The symbol should communicate observation and scanning. Front-facing, centered, square composition with generous safe padding so it scales cleanly as a Dock icon and README logo. The rounded tile occupies about 84% of the image width; outside the tile is truly transparent. Crisp, polished, professional, no tiny details, no scene or mockup, no perspective tilt, no extra objects. Absolutely no text, no initials, no letter S, no words, no numbers, no watermark. Deliver one 1024-by-1024 PNG icon with real alpha transparency.
```
