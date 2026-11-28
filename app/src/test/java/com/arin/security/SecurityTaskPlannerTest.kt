package com.arin.security

import org.junit.Assert.assertEquals
import org.junit.Test

class SecurityTaskPlannerTest {
    @Test fun hackThisAppSelectsApkAudit() {
        assertEquals(SecurityTaskPlanner.Task.APK_AUDIT, SecurityTaskPlanner.plan("hack this app").task)
    }

    @Test fun websiteSelectsWebAudit() {
        assertEquals(SecurityTaskPlanner.Task.WEB_AUDIT, SecurityTaskPlanner.plan("audit https://example.org").task)
    }

    @Test fun routerRequiresPermission() {
        val p = SecurityTaskPlanner.plan("check my router")
        assertEquals(SecurityTaskPlanner.Task.ROUTER_AUDIT, p.task)
        assertEquals(true, p.needsTargetPermission)
    }

    @Test fun evidenceSelectsForensics() {
        assertEquals(SecurityTaskPlanner.Task.FORENSICS, SecurityTaskPlanner.plan("hash this evidence").task)
    }
}
