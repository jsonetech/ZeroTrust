// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "d2note-mcp-server",
    products: [
        .executable(name: "zerotrust-d2-mcp", targets: ["D2NoteMcpServerCLI"]),
    ],
    dependencies: [
        // Local path dependency: the parent swift/ package provides the
        // D2Note verifier library (crypto, parser, quorum, evidence pack).
        // SwiftPM derives the dependency identity from the path basename
        // ("swift"), so the product references below use package: "swift".
        .package(path: "../"),
    ],
    targets: [
        // libsodium bindings used ONLY by the test target to generate real
        // Ed25519 signatures for fixtures (crypto_sign_seed_keypair /
        // crypto_sign_detached). The server itself never signs anything.
        .systemLibrary(
            name: "CSodiumFixtures",
            pkgConfig: "libsodium",
            providers: [.apt(["libsodium-dev"])]
        ),
        .target(
            name: "D2NoteMcpServer",
            dependencies: [.product(name: "D2Note", package: "swift")]
        ),
        .executableTarget(
            name: "D2NoteMcpServerCLI",
            dependencies: ["D2NoteMcpServer"]
        ),
        .testTarget(
            name: "D2NoteMcpServerTests",
            dependencies: [
                "D2NoteMcpServer",
                "CSodiumFixtures",
                .product(name: "D2Note", package: "swift"),
            ]
        ),
    ]
)
