package com.arin.security

import android.content.Context
import android.util.Base64
import com.arin.terminal.Linux
import com.arin.terminal.Shell
import com.arin.terminal.Termux

/** Installs and verifies the subset of the security toolkit that can run in Arin's ARM64 Ubuntu/PRoot. */
object SecurityToolManager {
    fun linuxAvailable(context: Context) = Linux.installed(context)

    suspend fun install(context: Context, onLine: (String) -> Unit = {}): Termux.Result {
        if (!Linux.installed(context)) return Termux.Result("", "", null,
            "Arin's built-in Linux is not installed. Open Settings → Linux → Install Linux first.")
        val script = context.assets.open("security-toolkit-setup.sh").bufferedReader().use { it.readText() }
        val encoded = Base64.encodeToString(script.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        val command = "mkdir -p /root/.arin && echo '$encoded' | base64 -d > /root/.arin/security-toolkit-setup.sh && chmod 700 /root/.arin/security-toolkit-setup.sh && bash /root/.arin/security-toolkit-setup.sh"
        return Linux.run(context, command, timeoutMs = 90 * 60_000L, onOutput = onLine)
    }

    suspend fun verify(context: Context, onLine: (String) -> Unit = {}): Termux.Result {
        if (!Linux.installed(context)) return Termux.Result("", "", null, "Arin's built-in Linux is not installed.")
        val command = "if [ -x /root/.arin/security-toolkit-verify.sh ]; then bash /root/.arin/security-toolkit-verify.sh; else echo 'Security toolkit installer has not run yet.'; exit 2; fi"
        return Linux.run(context, command, timeoutMs = 5 * 60_000L, onOutput = onLine)
    }

    suspend fun runSafeDiagnostic(context: Context, tool: String, target: String? = null): Termux.Result {
        if (!Linux.installed(context)) return Termux.Result("", "", null, "Install Arin Linux first.")
        val safe = when (tool.lowercase()) {
            "nmap" -> "command -v nmap && nmap -sT -sV --version-light --top-ports 20 --host-timeout 60s ${target?.let { "'${it.replace("'", "")}'" } ?: "127.0.0.1"}"
            "testssl" -> "command -v testssl.sh && testssl.sh --fast --warnings off ${target?.let { "'${it.replace("'", "")}'" } ?: "--help"}"
            "yara" -> "command -v yara && yara --version"
            "androguard" -> "source /opt/arin-security-venv/bin/activate 2>/dev/null && python -c 'import androguard; print(androguard.__version__)'"
            else -> return Termux.Result("", "", null, "This diagnostic is not in the approved local diagnostic list.")
        }
        return Linux.run(context, safe, timeoutMs = 3 * 60_000L)
    }


    /**
     * Runs the local APK toolchain automatically. If the security-tool installer has not run,
     * it is started first; the selected APK is copied into Arin's private Linux rootfs.
     * This is static analysis only and does not attempt to exploit the app or bypass its controls.
     */
    suspend fun auditApk(context: Context, apk: java.io.File, onLine: (String) -> Unit = {}): Termux.Result {
        if (!Linux.installed(context)) return Termux.Result("", "", null, "Install Arin Linux first.")
        if (!apk.isFile || apk.length() == 0L) return Termux.Result("", "", null, "The selected APK is missing or empty.")
        onLine("Checking Arin Linux and the APK-analysis toolchain…")
        if (!Linux.androidBuildReady(context)) {
            onLine("Preparing the Android SDK and ARM64 build utilities required by the APK toolkit…")
            val build = Linux.installAndroidBuild(context, onLine)
            if (build.exitCode != 0 || build.error != null || !Linux.androidBuildReady(context)) {
                onLine("Android build utilities could not be fully installed; continuing with the tools already available.")
            }
        }
        if (!Linux.apkToolkitReady(context)) {
            onLine("Installing JADX, Apktool, APKEditor, dex2jar, Androguard and signing utilities automatically…")
            val apkTools = Linux.installApkToolkit(context, onLine)
            if (apkTools.exitCode != 0 || apkTools.error != null) {
                onLine("Some APK tools did not install; continuing with the tools already available.")
            }
        }
        onLine("Checking the security-tool environment…")
        val verify = verify(context) { onLine(it) }
        val needsInstall = verify.exitCode != 0 || verify.combined().contains("MISSING")
        if (needsInstall) {
            onLine("Installing compatible security tools automatically. This may take time and needs an internet connection…")
            val installed = install(context, onLine)
            if (installed.exitCode != 0 || installed.error != null) {
                onLine("Some optional tools did not install. Continuing with tools that are available…")
            }
        }
        val root = Linux.rootfs(context)
        val files = java.io.File(root, "root/files").apply { mkdirs() }
        val linuxApk = java.io.File(files, "arin-input.apk")
        apk.inputStream().use { input -> linuxApk.outputStream().use { output -> input.copyTo(output) } }
        val script = context.assets.open("security-apk-audit.sh").bufferedReader().use { it.readText() }
        val scriptFile = java.io.File(root, "root/.arin/security-apk-audit.sh")
        scriptFile.parentFile?.mkdirs()
        scriptFile.writeText(script)
        val reportDir = "/root/files/arin-apk-audit"
        onLine("Running APK metadata, manifest, decompilation and source scans…")
        val command = "chmod 700 /root/.arin/security-apk-audit.sh && bash /root/.arin/security-apk-audit.sh /root/files/arin-input.apk $reportDir"
        return Linux.run(context, command, timeoutMs = 45 * 60_000L, onOutput = onLine)
    }

}
