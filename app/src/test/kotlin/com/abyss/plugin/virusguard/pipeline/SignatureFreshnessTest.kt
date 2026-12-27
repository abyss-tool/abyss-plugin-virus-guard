package com.abyss.plugin.virusguard.pipeline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 特征库新鲜度单测（N-VIR-003 FR-004 / AC-001）。
 *
 * 覆盖四档新鲜度、阈值边界、时钟回拨与策略校验。
 */
class SignatureFreshnessTest {

    private val day = SignatureFreshnessEvaluator.MS_PER_DAY

    @Test
    fun `never updated yields UNKNOWN with negative age`() {
        val a = SignatureFreshnessEvaluator.evaluate(updatedAtMs = 0L, nowMs = 1_000_000L)
        assertEquals(SignatureFreshness.UNKNOWN, a.freshness)
        assertEquals(-1L, a.ageDays)
        assertTrue(a.message.contains("尚未"))
    }

    @Test
    fun `fresh within threshold reports age days`() {
        val now = 100L * day
        val a = SignatureFreshnessEvaluator.evaluate(now - 3 * day, now)
        assertEquals(SignatureFreshness.FRESH, a.freshness)
        assertEquals(3L, a.ageDays)
    }

    @Test
    fun `exactly at fresh boundary stays FRESH`() {
        val now = 100L * day
        val a = SignatureFreshnessEvaluator.evaluate(now - 7 * day, now)
        assertEquals(SignatureFreshness.FRESH, a.freshness)
        assertEquals(7L, a.ageDays)
    }

    @Test
    fun `stale between thresholds`() {
        val now = 100L * day
        val a = SignatureFreshnessEvaluator.evaluate(now - 20 * day, now)
        assertEquals(SignatureFreshness.STALE, a.freshness)
        assertEquals(20L, a.ageDays)
        assertTrue(a.message.contains("偏旧"))
    }

    @Test
    fun `expired beyond stale threshold`() {
        val now = 100L * day
        val a = SignatureFreshnessEvaluator.evaluate(now - 45 * day, now)
        assertEquals(SignatureFreshness.EXPIRED, a.freshness)
        assertEquals(45L, a.ageDays)
        assertTrue(a.message.contains("过期"))
    }

    @Test
    fun `clock rollback never yields negative days`() {
        val now = 100L * day
        val a = SignatureFreshnessEvaluator.evaluate(now + 10 * day, now)
        assertEquals(SignatureFreshness.FRESH, a.freshness)
        assertEquals(0L, a.ageDays)
    }

    @Test
    fun `custom policy respected`() {
        val policy = FreshnessPolicy(maxFreshDays = 1, maxStaleDays = 2)
        val now = 10L * day
        assertEquals(
            SignatureFreshness.STALE,
            SignatureFreshnessEvaluator.evaluate(now - 2 * day, now, policy).freshness,
        )
        assertEquals(
            SignatureFreshness.EXPIRED,
            SignatureFreshnessEvaluator.evaluate(now - 3 * day, now, policy).freshness,
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun `policy rejects stale less than fresh`() {
        FreshnessPolicy(maxFreshDays = 10, maxStaleDays = 5)
    }
}
