package com.abyss.plugin.virusguard.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** [GuardSelfProtect] 档位决策、归一化与防抖的纯逻辑单测。 */
class GuardSelfProtectTest {

    @Test
    fun standardPlanKeepsOnlyBaseline() {
        val plan = GuardSelfProtect.planFor(GuardSelfProtect.LEVEL_STANDARD)
        assertFalse(plan.usePeriodicJob)
        assertFalse(plan.useAlarmFallback)
        assertFalse(plan.useMultiBroadcast)
        assertFalse(plan.useCrossProcessGuard)
    }

    @Test
    fun maximumPlanEnablesAllChannels() {
        val plan = GuardSelfProtect.planFor(GuardSelfProtect.LEVEL_MAXIMUM)
        assertTrue(plan.usePeriodicJob)
        assertTrue(plan.useAlarmFallback)
        assertTrue(plan.useMultiBroadcast)
        assertTrue(plan.useCrossProcessGuard)
    }

    @Test
    fun unknownLevelFallsBackToStandard() {
        val plan = GuardSelfProtect.planFor("turbo")
        assertFalse(plan.usePeriodicJob)
        assertEquals(GuardSelfProtect.LEVEL_STANDARD, GuardSelfProtect.normalizeLevel("turbo"))
        assertEquals(GuardSelfProtect.LEVEL_STANDARD, GuardSelfProtect.normalizeLevel(null))
        assertEquals(GuardSelfProtect.LEVEL_MAXIMUM, GuardSelfProtect.normalizeLevel(GuardSelfProtect.LEVEL_MAXIMUM))
    }

    @Test
    fun reviveDebounceRespectsMinGap() {
        val now = 10_000L
        assertTrue(GuardSelfProtect.shouldRevive(now, 0L))
        assertFalse(GuardSelfProtect.shouldRevive(now, now - 1_000L))
        assertTrue(GuardSelfProtect.shouldRevive(now, now - GuardSelfProtect.MIN_REVIVE_GAP_MS))
    }

    @Test
    fun intervalsMeetPlatformFloor() {
        // JobScheduler 周期下限 15 分钟：低于则平台拒绝登记。
        assertTrue(GuardSelfProtect.JOB_INTERVAL_MS >= 15 * 60 * 1000L)
        // 闹钟兜底周期不短于任务周期，避免过密唤醒。
        assertTrue(GuardSelfProtect.ALARM_INTERVAL_MS >= GuardSelfProtect.JOB_INTERVAL_MS)
    }

    @Test
    fun levelLabel() {
        assertEquals("极限", GuardSelfProtect.levelLabel(GuardSelfProtect.LEVEL_MAXIMUM))
        assertEquals("标准", GuardSelfProtect.levelLabel("anything"))
    }
}
