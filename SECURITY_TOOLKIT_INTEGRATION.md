# Arin 113 — Integrated Security Toolkit

This package carries forward the security-toolkit implementation previously added to Arin Build 109 into the uploaded Arin 113 source tree.

## Integrated source
- Security tool catalog and categories: `app/src/main/java/com/arin/security/SecurityToolkit.kt`.
- Security workstation UI with Tool Catalog tab and natural-language catalog routing: `app/src/main/java/com/arin/security/SecurityScreen.kt`.
- Existing APK, network, web/API, vulnerability-intelligence and digital-forensics source files from Arin 113 are retained.
- Catalog validation tests: `app/src/test/java/com/arin/security/SecurityToolkitTest.kt`.
- Existing Android security screen tests from Arin 113 are retained.

## Safety and platform limits
The catalog includes legitimate tools for authorized APK/mobile assessment, network and Wi-Fi/router configuration review, web/API testing, source-code and supply-chain scanning, server/cloud review, forensics and isolated training labs. It is a catalog and integration guide; it does not mean every external binary is bundled, installed, rooted, or executable on this phone. Tools must be obtained from official sources with licenses and checksums verified. Android/PRoot does not grant root, Wi-Fi monitor mode, packet injection, or unrestricted packet capture.

Named website/host/router active checks require the app's permission confirmation gate. Passive local network information and user-selected file analysis remain available without that target gate. Do not use this workstation outside systems you own or are explicitly authorized to assess.

## Build status
The source archive was structurally merged and ZIP integrity-checked. No Gradle build, Android compilation, emulator test, or physical-device test is claimed by this merge operation.
