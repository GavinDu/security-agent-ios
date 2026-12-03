import Foundation
import ProjectDescription

// Replace this with your Apple Developer Team ID before signing.
let teamID = ProcessInfo.processInfo.environment["AGENT_APP_TEAM_ID"] ?? ""

let common: SettingsDictionary = [
    "SWIFT_VERSION": "5.9",
    "IPHONEOS_DEPLOYMENT_TARGET": "17.6",
    "MACOSX_DEPLOYMENT_TARGET": "14.0",
    "MARKETING_VERSION": "0.1.0",
    "CURRENT_PROJECT_VERSION": "1",
    "CODE_SIGN_STYLE": "Automatic"
]
let signing = common.merging(["DEVELOPMENT_TEAM": .string(teamID)]) { _, new in new }

// Rust BoringTun is an extension-private static protocol engine.
// AgentApp remains Swift; it only embeds the PacketTunnel extension.
let bridgeSettings = signing.merging([
    "LIBRARY_SEARCH_PATHS": "$(inherited) $(BUILT_PRODUCTS_DIR)/BoringTunBridge",
    "OTHER_LDFLAGS": "$(inherited) -lboringtun",
    "HEADER_SEARCH_PATHS": "$(inherited) $(SRCROOT)/Vendor/boringtun/boringtun/src",
    "SWIFT_OBJC_BRIDGING_HEADER": "$(SRCROOT)/ios/PacketTunnel/BoringTunBridge.h",
    "ENABLE_USER_SCRIPT_SANDBOXING": "NO",
    "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "$(inherited) SECURITY_AGENT_PACKET_TUNNEL"
]) { _, new in new }

let project = Project(
    name: "SecurityAgent",
    targets: [
        .target(
            name: "AgentApp",
            destinations: .iOS,
            product: .app,
            bundleId: "com.gavindu.securityagent.ios",
            deploymentTargets: .iOS("17.6"),
            infoPlist: .extendingDefault(with: [
                "CFBundleDisplayName": "Security Agent",
                "NSCameraUsageDescription": "Scan a pairing QR code from your Mac Mini.",
                "NSMicrophoneUsageDescription": "Record a voice prompt when you choose voice input.",
                "NSSpeechRecognitionUsageDescription": "Transcribe speech into a chat prompt.",
                "NSAppTransportSecurity": [
                    "NSAllowsArbitraryLoadsInWebContent": true
                ]
            ]),
            sources: ["ios/AgentApp/**/*.swift", "Shared/**/*.swift"],
            entitlements: "ios/Entitlements/AgentApp.entitlements",
            dependencies: [.target(name: "PacketTunnel")],
            settings: .settings(base: signing)
        ),
        .target(
            name: "PacketTunnel",
            destinations: .iOS,
            product: .appExtension,
            bundleId: "com.gavindu.securityagent.ios.PacketTunnel",
            deploymentTargets: .iOS("17.6"),
            infoPlist: .extendingDefault(with: [
                "CFBundleDisplayName": "Agent Packet Tunnel",
                "NSExtension": [
                    "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel",
                    "NSExtensionPrincipalClass": "$(PRODUCT_MODULE_NAME).PacketTunnelProvider"
                ]
            ]),
            sources: ["ios/PacketTunnel/**/*.swift", "Shared/**/*.swift"],
            entitlements: "ios/Entitlements/PacketTunnel.entitlements",
            scripts: [
                .pre(
                    script: "bash \"$SRCROOT/scripts/build-boringtun.sh\"",
                    name: "Build pinned Rust BoringTun",
                    basedOnDependencyAnalysis: false
                )
            ],
            dependencies: [],
            settings: .settings(base: bridgeSettings)
        ),
        .target(
            name: "AgentMac",
            destinations: .macOS,
            product: .app,
            bundleId: "com.gavindu.securityagent.macos",
            deploymentTargets: .macOS("14.0"),
            infoPlist: .extendingDefault(with: [
                "CFBundleDisplayName": "Security Agent Mac",
                "NSCameraUsageDescription": "Scan the iPhone public pairing QR code when requested."
            ]),
            sources: ["macos/AgentMac/**/*.swift", "Shared/**/*.swift"],
            settings: .settings(base: signing)
        ),
        .target(
            name: "AgentAppTests",
            destinations: .iOS,
            product: .unitTests,
            bundleId: "com.gavindu.securityagent.ios.tests",
            deploymentTargets: .iOS("17.6"),
            sources: ["Tests/iOS/**/*.swift"],
            dependencies: [.target(name: "AgentApp")],
            settings: .settings(base: signing)
        )
    ],
    schemes: [
        .scheme(
            name: "AgentApp",
            shared: true,
            buildAction: .buildAction(targets: [.target("AgentApp")]),
            testAction: .targets([.testableTarget(target: .target("AgentAppTests"))])
        ),
        .scheme(name: "AgentMac", shared: true, buildAction: .buildAction(targets: [.target("AgentMac")]))
    ]
)
