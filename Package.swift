// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "EveryCloudForEveryone",
    platforms: [
        .iOS(.v18),
        .macOS(.v13)
    ],
    products: [
        .library(
            name: "EveryCloudForEveryone",
            targets: ["EveryCloudForEveryone"]
        )
    ],
    dependencies: [
        .package(
            url: "https://github.com/apple/swift-crypto.git",
            from: "3.0.0"
        ),
        .package(
            url: "https://github.com/krzyzanowskim/CryptoSwift.git",
            from: "1.8.3"
        ),
        .package(
            url: "https://github.com/tmthecoder/Argon2Swift.git",
            branch: "main"
        ),
        .package(
            url: "https://github.com/Argsment/BLAKE3.git",
            branch: "main"
        )
    ],
    targets: [
        .target(
            name: "EveryCloudForEveryone",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoSwift", package: "CryptoSwift"),
                .product(name: "Argon2Swift", package: "Argon2Swift"),
                "BLAKE3"
            ],
            path: "Sources/EveryCloudForEveryone"
        ),
        .testTarget(
            name: "EveryCloudForEveryoneTests",
            dependencies: [
                "EveryCloudForEveryone"
            ],
            path: "Tests/EveryCloudForEveryoneTests"
        )
    ]
)
