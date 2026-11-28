package com.arin.security

/**
 * Deterministic first-pass router for the Security Agent.
 * "Hack this app" is interpreted as an authorized security assessment of an APK the user supplies.
 * It never selects credential theft, persistence, stealth, destructive actions, or exploitation.
 */
object SecurityTaskPlanner {
    enum class Task { APK_AUDIT, WEB_AUDIT, NETWORK_AUDIT, ROUTER_AUDIT, DEVICE_DISCOVERY, FORENSICS, TOOL_STATUS, SOURCE_REVIEW, UNKNOWN }

    data class Plan(val task: Task, val explanation: String, val needsTargetPermission: Boolean = false)

    fun plan(request: String): Plan {
        val t = request.lowercase()
        return when {
            Regex("""\b(evidence|hash|forensic|integrity|custody)\b""").containsMatchIn(t) ->
                Plan(Task.FORENSICS, "Evidence collection and integrity verification.")
            Regex("""\b(tool|toolkit|install|update|verify)\b""").containsMatchIn(t) ->
                Plan(Task.TOOL_STATUS, "Install or verify compatible security tools in Arin Linux.")
            Regex("""\b(fix|repair|patch)\b""").containsMatchIn(t) &&
                Regex("""\b(project|source|code|repository)\b""").containsMatchIn(t) ->
                Plan(Task.SOURCE_REVIEW, "Review the user's own source project and propose minimal fixes.")
            Regex("""\b(router|gateway)\b""").containsMatchIn(t) ->
                Plan(Task.ROUTER_AUDIT, "Check the explicitly authorized local router.", true)
            Regex("""\b(wi-?fi|network|dns|internet)\b""").containsMatchIn(t) ->
                Plan(Task.NETWORK_AUDIT, "Inspect local network configuration and connectivity.")
            Regex("""\b(devices|who is on|what is on|discover hosts)\b""").containsMatchIn(t) ->
                Plan(Task.DEVICE_DISCOVERY, "Discover devices on the current local network.", true)
            Regex("""\b(https?://|website|web site|web app|api|domain)\b""").containsMatchIn(t) ->
                Plan(Task.WEB_AUDIT, "Run a scoped, non-destructive website/API assessment.", true)
            Regex("""\b(apk|android app|this app|my app|application|hack|pentest|penetration test|security test|audit)\b""").containsMatchIn(t) ->
                Plan(Task.APK_AUDIT, "Perform an authorized APK security assessment using Android analysis and compatible Linux tools.")
            else -> Plan(Task.UNKNOWN, "The requested security task is not specific enough to choose a safe toolchain.")
        }
    }
}
