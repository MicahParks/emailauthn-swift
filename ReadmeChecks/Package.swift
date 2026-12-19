// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "ReadmeChecks",
    platforms: [
        .macOS(.v10_15)
    ],
    dependencies: [
        .package(name: "EmailAuthn", path: "..")
    ],
    targets: [
        .target(
            name: "ReadmeChecks",
            dependencies: [
                .product(name: "EmailAuthn", package: "EmailAuthn")
            ]
        ),
        .testTarget(
            name: "ReadmeChecksTests",
            dependencies: [
                "ReadmeChecks",
                .product(name: "EmailAuthn", package: "EmailAuthn"),
            ],
            resources: [
                .copy("vectors.json")
            ]
        ),
    ]
)
