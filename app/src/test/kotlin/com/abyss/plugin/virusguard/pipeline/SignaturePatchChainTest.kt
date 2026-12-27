package com.abyss.plugin.virusguard.pipeline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 差量链规划器单测（N-VIR-003 FR-001/FR-003/FR-005）。
 *
 * 覆盖：单段 / 多段可用、无起点、多起点、多后继、非单调、体积上限、空通道。
 */
class SignaturePatchChainTest {

    private fun patch(from: String, to: String, size: Long = 1024L): SignaturePatch =
        SignaturePatch(
            fromVersion = from,
            toVersion = to,
            url = "https://cdn.example.org/delta/$from-$to.bin",
            sha256 = "a".repeat(64),
            sizeBytes = size,
        )

    private fun applicable(plan: PatchPlan): PatchPlan.Applicable {
        assertTrue("期望 Applicable，实际 $plan", plan is PatchPlan.Applicable)
        return plan as PatchPlan.Applicable
    }

    private fun rejected(plan: PatchPlan): PatchPlan.Rejected {
        assertTrue("期望 Rejected，实际 $plan", plan is PatchPlan.Rejected)
        return plan as PatchPlan.Rejected
    }

    @Test
    fun `empty channel is rejected`() {
        val r = rejected(SignaturePatchPlanner.plan("1.0.0", emptyList()))
        assertEquals(PatchRejectReason.NO_PATCH, r.reason)
    }

    @Test
    fun `single segment applies`() {
        val plan = applicable(SignaturePatchPlanner.plan("1.0.0", listOf(patch("1.0.0", "1.0.1"))))
        assertEquals("1.0.0", plan.fromVersion)
        assertEquals("1.0.1", plan.toVersion)
        assertEquals(1, plan.steps.size)
        assertEquals(1024L, plan.totalBytes)
    }

    @Test
    fun `two segments chain in order`() {
        val plan = applicable(
            SignaturePatchPlanner.plan(
                "1.0.0",
                listOf(patch("1.0.1", "1.0.2"), patch("1.0.0", "1.0.1")),
            ),
        )
        assertEquals("1.0.2", plan.toVersion)
        assertEquals(2, plan.steps.size)
        assertEquals(listOf("1.0.0", "1.0.1"), plan.steps.map { it.fromVersion })
        assertEquals(2048L, plan.totalBytes)
    }

    @Test
    fun `no segment from current version is rejected`() {
        val r = rejected(SignaturePatchPlanner.plan("1.0.0", listOf(patch("1.0.5", "1.0.6"))))
        assertEquals(PatchRejectReason.VERSION_MISMATCH, r.reason)
    }

    @Test
    fun `invalid current version is rejected`() {
        val r = rejected(SignaturePatchPlanner.plan("not-semver", listOf(patch("1.0.0", "1.0.1"))))
        assertEquals(PatchRejectReason.VERSION_MISMATCH, r.reason)
    }

    @Test
    fun `multiple starting segments is rejected`() {
        val r = rejected(
            SignaturePatchPlanner.plan("1.0.0", listOf(patch("1.0.0", "1.0.1"), patch("1.0.0", "1.0.2"))),
        )
        assertEquals(PatchRejectReason.DUPLICATE_SEGMENT, r.reason)
    }

    @Test
    fun `multiple successors is rejected`() {
        val r = rejected(
            SignaturePatchPlanner.plan(
                "1.0.0",
                listOf(patch("1.0.0", "1.0.1"), patch("1.0.1", "1.0.2"), patch("1.0.1", "1.0.3")),
            ),
        )
        assertEquals(PatchRejectReason.DUPLICATE_SEGMENT, r.reason)
    }

    @Test
    fun `non monotonic segment is rejected`() {
        val r = rejected(SignaturePatchPlanner.plan("1.0.2", listOf(patch("1.0.2", "1.0.1"))))
        assertEquals(PatchRejectReason.NOT_MONOTONIC, r.reason)
    }

    @Test
    fun `segment exceeding single size limit is rejected`() {
        val r = rejected(
            SignaturePatchPlanner.plan("1.0.0", listOf(patch("1.0.0", "1.0.1", size = 40L * 1024 * 1024))),
        )
        assertEquals(PatchRejectReason.EXCEEDS_SIZE_LIMIT, r.reason)
    }

    @Test
    fun `chain exceeding total size limit is rejected`() {
        val plan = SignaturePatchPlanner.plan(
            "1.0.0",
            listOf(patch("1.0.0", "1.0.1", size = 600L), patch("1.0.1", "1.0.2", size = 600L)),
            maxTotalBytes = 1000L,
        )
        assertEquals(PatchRejectReason.EXCEEDS_SIZE_LIMIT, rejected(plan).reason)
    }

    @Test
    fun `semver order not string order`() {
        // 1.0.10 的字符串序大于 1.0.9，作为后继应被正确接受（数值递增）
        val plan = applicable(
            SignaturePatchPlanner.plan("1.0.9", listOf(patch("1.0.9", "1.0.10"))),
        )
        assertEquals("1.0.10", plan.toVersion)
    }
}
