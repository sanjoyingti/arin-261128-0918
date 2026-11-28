package com.arin.security

import java.net.URI

/**
 * Catalog of optional, legitimate security-assessment tools. This is deliberately a catalog, not an
 * installer: Arin must verify platform support, official source, license and checksum before installing
 * any external binary. Android/PRoot limitations are shown rather than hidden.
 */
object SecurityToolkit {
    enum class Area { ANDROID_APK, NETWORK, WIFI, WEB_API, SOURCE_CODE, SERVER_CLOUD, FORENSICS, LAB }
    data class Tool(
        val name: String,
        val area: Area,
        val purpose: String,
        val environment: String,
        val mode: String = "Authorized assessment",
        val note: String = ""
    )

    val tools = listOf(
        Tool("JADX", Area.ANDROID_APK, "Decompile and inspect DEX into readable Java-like source", "Ubuntu/PRoot or desktop Linux", note = "Static analysis only; decompilation does not prove runtime behavior."),
        Tool("Apktool", Area.ANDROID_APK, "Decode APK resources and manifest for inspection", "Ubuntu/PRoot or desktop Linux"),
        Tool("ApkAnalyzer / AAPT2", Area.ANDROID_APK, "Inspect APK metadata, manifest and resources", "Android SDK tools / Linux"),
        Tool("Androguard", Area.ANDROID_APK, "Programmatic APK, DEX and manifest analysis", "Python environment"),
        Tool("MobSF", Area.ANDROID_APK, "Mobile application static and controlled dynamic analysis", "Docker/Linux or supported deployment", note = "Dynamic analysis commonly needs a separate test device/emulator."),
        Tool("Frida", Area.ANDROID_APK, "Runtime instrumentation for owned apps and authorized test builds", "Compatible rooted/test device or supported instrumentation setup", note = "Ordinary Android app sandbox/PRoot does not grant root."),
        Tool("Objection", Area.ANDROID_APK, "Assisted mobile application runtime assessment", "Python + compatible Frida environment"),
        Tool("Nmap", Area.NETWORK, "Host discovery and service/version inventory within approved scope", "Ubuntu/PRoot or external Linux", note = "Raw packet features may be unavailable on unrooted Android; use supported connect-based checks."),
        Tool("Netcat", Area.NETWORK, "Basic TCP connectivity diagnostics", "Ubuntu/PRoot or Termux"),
        Tool("iproute2", Area.NETWORK, "Inspect local interfaces, routes and neighbors where permitted", "Android/Linux", note = "Android restricts some interface and neighbor information."),
        Tool("TShark / Wireshark", Area.NETWORK, "Analyze imported PCAP captures and supported live captures", "Linux/desktop", note = "PCAP file analysis is more practical on an unrooted phone than unrestricted live capture."),
        Tool("tcpdump", Area.NETWORK, "Capture packets where device privileges and interface support allow", "Rooted/privileged Linux environment", note = "Not available as unrestricted packet capture in ordinary Android PRoot."),
        Tool("testssl.sh", Area.WEB_API, "Assess TLS protocol and certificate configuration", "Shell + OpenSSL"),
        Tool("SSLyze", Area.WEB_API, "TLS configuration and certificate assessment", "Python environment"),
        Tool("OWASP ZAP", Area.WEB_API, "Passive and authorized active web application testing", "Desktop/Linux or supported container", note = "Active scans require explicit target scope."),
        Tool("WhatWeb", Area.WEB_API, "Identify web technologies from normal HTTP responses", "Ruby/Linux"),
        Tool("Nikto", Area.WEB_API, "Check web-server configuration and known exposures", "Perl/Linux", note = "Run only against explicitly authorized targets."),
        Tool("Nuclei", Area.WEB_API, "Template-based checks for known exposures", "Go/Linux", note = "Use vetted non-destructive templates and strict allowlisted scope."),
        Tool("Schemathesis", Area.WEB_API, "Test APIs from OpenAPI/GraphQL schemas", "Python environment", note = "Use non-destructive test accounts and endpoints."),
        Tool("Semgrep", Area.SOURCE_CODE, "Static analysis for insecure code patterns", "CLI / supported CI"),
        Tool("Gitleaks", Area.SOURCE_CODE, "Detect and redact secrets in owned repositories", "CLI / supported CI"),
        Tool("Trivy", Area.SOURCE_CODE, "Scan dependencies, container images and configuration", "Linux/CI"),
        Tool("OSV-Scanner", Area.SOURCE_CODE, "Identify known dependency vulnerabilities", "CLI / CI"),
        Tool("Syft", Area.SOURCE_CODE, "Generate software bills of materials", "Linux/CI"),
        Tool("Checkov", Area.SERVER_CLOUD, "Review infrastructure-as-code configuration", "Python/Linux"),
        Tool("Prowler", Area.SERVER_CLOUD, "Audit cloud security posture using authorized cloud credentials", "Python/Linux", note = "Requires explicitly connected cloud account and scoped credentials."),
        Tool("Lynis", Area.SERVER_CLOUD, "Audit Linux host configuration", "Linux host", note = "PRoot cannot inspect or change host kernel security settings."),
        Tool("Trivy", Area.SERVER_CLOUD, "Assess container images and packages", "Linux/CI"),
        Tool("YARA", Area.FORENSICS, "Match files against trusted malware/artifact rules", "Compatible Linux/Android build"),
        Tool("file / strings / sha256sum", Area.FORENSICS, "Identify file types, inspect printable strings and hash evidence", "Linux/Android"),
        Tool("OWASP Juice Shop", Area.LAB, "Intentionally vulnerable web application for local training", "Isolated local lab"),
        Tool("DVWA / WebGoat", Area.LAB, "Deliberately vulnerable web security training targets", "Isolated local lab"),
        Tool("MobSF test apps", Area.LAB, "Practice mobile application security assessments", "Isolated emulator/test device")
    )

    fun forArea(area: Area): List<Tool> = tools.filter { it.area == area }

    /** Normalize only HTTP(S) targets; reject credentials, local file URIs and malformed hosts. */
    fun normalizeWebTarget(input: String): String? = runCatching {
        val raw = input.trim().let { if (it.contains("://")) it else "https://$it" }
        val u = URI(raw).normalize()
        require(u.scheme.equals("https", true) || u.scheme.equals("http", true))
        require(u.rawUserInfo == null && !u.host.isNullOrBlank())
        require(!u.host.equals("localhost", true) && !u.host.endsWith(".local", true))
        u.toASCIIString().trimEnd('/')
    }.getOrNull()

    /** Only accept a literal IPv4 address for a host-scan target. */
    fun validIpv4(input: String): Boolean {
        val p = input.trim().split('.')
        return p.size == 4 && p.all { part ->
            val n = part.toIntOrNull()
            part.isNotEmpty() && part.all(Char::isDigit) && n != null && n in 0..255
        }
    }
}
