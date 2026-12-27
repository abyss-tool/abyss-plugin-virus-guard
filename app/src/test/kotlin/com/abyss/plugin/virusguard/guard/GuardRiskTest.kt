package com.abyss.plugin.virusguard.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [GuardRisk] 纯函数打分单测：高危权限组合的等级跃迁。
 */
class GuardRiskTest {

    private val accessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    private val overlay = "android.permission.SYSTEM_ALERT_WINDOW"
    private val install = "android.permission.REQUEST_INSTALL_PACKAGES"

    @Test
    fun noSignals_isSafe() {
        val a = GuardRisk.assess("com.clean.app", emptySet())
        assertEquals(GuardRisk.Level.SAFE, a.level)
        assertEquals(0, a.score)
    }

    @Test
    fun accessibility_plus_overlay_isAtLeastMedium() {
        val a = GuardRisk.assess("com.lock.app", setOf(accessibility, overlay))
        assertTrue(a.level.ordinal >= GuardRisk.Level.MEDIUM.ordinal)
    }

    @Test
    fun lockRecipe_accessibilityOverlayInstall_isHigh() {
        val a = GuardRisk.assess("com.virus.app", setOf(accessibility, overlay, install))
        assertEquals(GuardRisk.Level.HIGH, a.level)
    }

    @Test
    fun accessibilityFlag_aloneCounts() {
        val a = GuardRisk.assess("com.x", emptySet(), hasAccessibilityService = true)
        assertTrue(a.signals.any { it.label.contains("无障碍") })
    }
}
