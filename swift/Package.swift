// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "d2note-verify",
    products: [
        .library(name: "D2Note", targets: ["D2Note"]),
        .executable(name: "verify-d2", targets: ["D2NoteCLI"]),
    ],
    targets: [
        .systemLibrary(
            name: "COQS",
            pkgConfig: "liboqs",
            providers: [
                .brew(["liboqs"]),
                .apt(["liboqs-dev"]),
            ]
        ),
        .systemLibrary(
            name: "CSodium",
            pkgConfig: "libsodium",
            providers: [
                .brew(["libsodium"]),
                .apt(["libsodium-dev"]),
            ]
        ),
        .systemLibrary(
            name: "COpenSSL",
            pkgConfig: "libcrypto",
            providers: [
                .brew(["openssl"]),
                .apt(["libssl-dev"]),
            ]
        ),
        .target(
            name: "D2Note",
            dependencies: ["COQS", "CSodium", "COpenSSL"]
        ),
        .executableTarget(
            name: "D2NoteCLI",
            dependencies: ["D2Note"]
        ),
        .testTarget(
            name: "D2NoteTests",
            dependencies: ["D2Note"]
        ),
    ]
)
