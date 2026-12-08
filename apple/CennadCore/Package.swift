// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CennadCore",
    platforms: [
        .macOS(.v15),
        .iOS(.v18)
    ],
    products: [
        .library(
            name: "CennadCore",
            targets: ["CennadCore"]
        ),
        .executable(
            name: "cennad-mcp",
            targets: ["cennad-mcp"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/groue/GRDB.swift.git", from: "7.0.0")
    ],
    targets: [
        .target(
            name: "CennadCore",
            dependencies: [
                .product(name: "GRDB", package: "GRDB.swift")
            ],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        ),
        .executableTarget(
            name: "cennad-mcp",
            dependencies: ["CennadCore"],
            path: "Sources/CennadMCP",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        ),
        .testTarget(
            name: "CennadCoreTests",
            dependencies: ["CennadCore"],
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
