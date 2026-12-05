// swift-tools-version:5.9
// Pure crypto + container format for Calculator+ iOS. No networking frameworks.
import PackageDescription

let package = Package(
    name: "CalcCore",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "CalcCore", targets: ["CalcCore"])],
    targets: [
        .target(name: "CalcCore"),
        // `swift run CalcCoreChecks` — test suite as an executable so it runs without full Xcode.
        .executableTarget(name: "CalcCoreChecks", dependencies: ["CalcCore"]),
    ]
)
