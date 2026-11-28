# Arin Build 109 — Security Toolkit Extension

This source extension adds a structured security-tool catalog and tighter target-scope enforcement to the existing Security workstation.

## Added

- `SecurityToolkit.kt`: categorized catalog covering Android APK/mobile assessment, network discovery, Wi-Fi/router configuration assessment, web/API security, source-code security, server/cloud review, forensics and isolated labs.
- Target normalization for HTTP(S) website inputs and IPv4 validation.
- A Tool Catalog tab in SecurityScreen.
- Security Agent natural-language routing to the catalog.
- Central authorization enforcement in the SecurityScreen `run` function for any named host/router/site target. Passive local network information and user-selected file analysis remain available without a target authorization confirmation.
- Router Agent path now requires the user's confirmation and a discovered gateway.
- Unit tests for target validation and catalog coverage.

## Important implementation boundary

The catalog does not claim that listed external tools are installed or executable. Tool integration depends on Android/PRoot/Termux capabilities, official package availability, architecture, licenses and often external Linux hosts or test devices. This patch does not download or bundle third-party binaries. In particular, ordinary Android PRoot is not root and does not grant Wi-Fi monitor mode, packet injection or unrestricted packet capture.

Existing APK, network, web/API and forensic implementations are preserved. Active testing of a named target is gated by the existing user permission confirmation. This is a basic confirmation gate, not a complete contractual authorization-management system; production use should add expiring per-target scope records and allowlists before supporting more advanced active testing.

## Validation

The ZIP input passed `unzip -t`. Gradle tests could not run in this environment because the wrapper attempted to download Gradle 8.14.3 and network DNS access to `services.gradle.org` was unavailable. No successful Android build or APK is claimed.
