package com.arin.security

import org.junit.Assert.*
import org.junit.Test

class SecurityToolkitTest {
    @Test fun webTargetsAreNormalizedAndRestrictedToHttpSchemes() {
        assertEquals("https://example.com", SecurityToolkit.normalizeWebTarget("example.com"))
        assertEquals("https://example.com/path", SecurityToolkit.normalizeWebTarget("https://example.com/path/"))
        assertNull(SecurityToolkit.normalizeWebTarget("file:///etc/passwd"))
        assertNull(SecurityToolkit.normalizeWebTarget("https://user:pass@example.com"))
        assertNull(SecurityToolkit.normalizeWebTarget("localhost"))
        assertNull(SecurityToolkit.normalizeWebTarget("router.local"))
    }

    @Test fun ipv4ValidationRejectsMalformedAndOutOfRangeAddresses() {
        assertTrue(SecurityToolkit.validIpv4("192.168.1.1"))
        assertFalse(SecurityToolkit.validIpv4("192.168.1.256"))
        assertFalse(SecurityToolkit.validIpv4("192.168.1"))
        assertFalse(SecurityToolkit.validIpv4("example.com"))
    }

    @Test fun catalogCoversRequiredSecurityDomains() {
        val areas = SecurityToolkit.tools.map { it.area }.toSet()
        assertTrue(areas.containsAll(SecurityToolkit.Area.values().toSet()))
        assertTrue(SecurityToolkit.tools.any { it.name == "Nmap" })
        assertTrue(SecurityToolkit.tools.any { it.name == "JADX" })
        assertTrue(SecurityToolkit.tools.any { it.name == "OWASP ZAP" })
    }
}
