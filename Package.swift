// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "EmailAuthn",
    platforms: [
        .iOS(.v13),
        .macOS(.v10_15),
        .tvOS(.v13),
        .watchOS(.v6),
    ],
    products: [
        .library(name: "EmailAuthn", targets: ["EmailAuthn"])
    ],
    dependencies: [
        .package(url: "https://github.com/connectrpc/connect-swift.git", from: "1.2.3"),
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.43.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "4.1.0"..<"6.0.0"),
    ],
    targets: [
        .target(
            name: "EmailAuthn",
            dependencies: [
                .product(name: "Connect", package: "connect-swift"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ]
        ),
        .testTarget(
            name: "EmailAuthnTests",
            dependencies: ["EmailAuthn"]
        ),
    ]
)
