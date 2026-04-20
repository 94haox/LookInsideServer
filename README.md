# LookInsideServer

Embeddable in-app inspection server and CLI for the LookInside ecosystem. Distributed under the MIT License.

This repository hosts the MIT-licensed runtime pieces of LookInside:

- `LookinServer` — the Objective-C/Swift library you embed in a debuggable macOS / iOS / tvOS app so the LookInside desktop client can introspect it
- `LookinServerInjected` — a dynamic library variant for runtime injection
- `LookinCore`, `LookinServerBase`, `LookinServerSwift` — shared runtime, data models, and Peertalk USB transport
- `LookinCoreClient` — client-side wrapper used by the CLI and the desktop app
- `lookinside` — command-line tool to discover targets, inspect metadata, fetch hierarchies, and export archives
- Sample hosts (`lookinside-mac-swift-host`, `lookinside-mac-objc-host`) and an `Example-iOS` demo

The desktop macOS client lives in a separate repository under GPL-3.0: [`LookInsideApp/LookInside`](https://github.com/LookInsideApp/LookInside).

## SwiftPM Integration

```swift
dependencies: [
    .package(url: "https://github.com/LookInsideApp/LookInsideServer.git", from: "1.0.0"),
],
targets: [
    .target(
        name: "YourApp",
        dependencies: [
            .product(name: "LookinServer", package: "LookInsideServer"),
        ]
    ),
]
```

For runtime injection, link the dynamic variant `LookinServerDynamic` or `LookinServerInjected` instead.

## Build

```bash
swift build
swift build -c debug --product lookinside
swift build -c debug --product LookinServerDynamic
swift build -c debug --product LookinServerInjected
swift build -c debug --product lookinside-mac-swift-host
swift build -c debug --product lookinside-mac-objc-host
```

## CLI

```bash
.build/debug/lookinside list --format json
.build/debug/lookinside inspect --target <id>
.build/debug/lookinside hierarchy --target <id>
.build/debug/lookinside export --target <id> --output ~/Desktop/sample.lookinside
```

See [`skills/lookinside-cli`](skills/lookinside-cli) for an integrated workflow guide.

## Licensing

- This repository: MIT (see [`LICENSE`](LICENSE))
- Peertalk (vendored): MIT, see [`Resources/Licenses/Peertalk.txt`](Resources/Licenses/Peertalk.txt)
- Upstream reference: [`QMUI/LookinServer`](https://github.com/QMUI/LookinServer)

## Acknowledgements

LookInsideServer is a community continuation of `QMUI/LookinServer`. Compatibility module names (`LookinServer`, `LookinShared`, `LookinCore`) are intentionally preserved to reduce migration friction.
