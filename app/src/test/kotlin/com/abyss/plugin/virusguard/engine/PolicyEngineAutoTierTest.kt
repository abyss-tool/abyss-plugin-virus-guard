package com.abyss.plugin.virusguard.engine

import com.abyss.plugin.virusguard.verdict.VerdictEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 自动处置档四条件门禁（N-VIR-007 / §4「显式档位」）。
 *
 * 默认档语义钉死：不传 [AutoDisposalContext] 时任何档位都不出现 UNINSTALL
 * （N-VIR-006 FR-001）；显式开启后也只在 LOCKDOWN + 四条件齐备时出现。
 */
class PolicyEngineAutoTierTest {

    private fun report(
        decisive: Boolean = true,
        whitelisted: Boolean = false,
        verdict: ThreatVerdict = ThreatVerdict.MALICIOUS,
    ) = VerdictReport(
        id = "t", target = "com.bad.app", kind = TargetKind.APK,
        verdict = verdict, confidence = 95, fusedScore = 92,
        family = "trojan", lineage = null, sha256 = "00".repeat(32),
        engines = if (decisive) {
            listOf(EngineScore("sig", "签名引擎", 92, "证书黑名单命中", 1.0, 100, null, null, true))
        } else {
            listOf(EngineScore("heur", "启发式", 92, "仅启发式命中", 1.0, 80))
        },
        signals = emptyList(), traces = emptyList(),
        whitelisted = whitelisted, durationMs = 1, createdAt = 0,
    )

    private val fullAuto = AutoDisposalContext(
        enabled = true,
        candidateCount = 1,
        snapshotAvailable = true,
    )

    @Test
    fun `四条件齐备且 LOCKDOWN - UNINSTALL（自动处置档正向路径）`() {
        val decision = PolicyEngine.decide(report(), ProtectionLevel.LOCKDOWN, fullAuto)
        assertEquals(DisposalAction.UNINSTALL, decision.action)
        assertTrue(decision.automatic)
        assertEquals(VerdictEngine.Verdict.REVIEW, decision.legacy)
        assertTrue(PolicyEngine.missingAutoConditions(report(), fullAuto).isEmpty())
    }

    @Test
    fun `缺任一条件 - 降级 QUARANTINE 且人话点名缺项`() {
        val cases = listOf(
            "快照恢复码" to fullAuto.copy(snapshotAvailable = false),
            "候选唯一" to fullAuto.copy(candidateCount = 2),
            "候选唯一" to fullAuto.copy(candidateCount = null),
        )
        for ((name, ctx) in cases) {
            val decision = PolicyEngine.decide(report(), ProtectionLevel.LOCKDOWN, ctx)
            assertEquals("$name 缺失时不得 UNINSTALL", DisposalAction.QUARANTINE, decision.action)
            assertTrue(decision.reason.contains(name))
        }
        // 非决定性证据（仅启发式单信号）：名称单信号不得单独定性
        val weak = PolicyEngine.decide(report(decisive = false), ProtectionLevel.LOCKDOWN, fullAuto)
        assertEquals(DisposalAction.QUARANTINE, weak.action)
        assertTrue(weak.reason.contains("决定性证据"))
    }

    @Test
    fun `自动档只在 LOCKDOWN 出现 - 其余档位永不 UNINSTALL`() {
        listOf(ProtectionLevel.BASIC, ProtectionLevel.STANDARD, ProtectionLevel.STRICT).forEach { level ->
            val decision = PolicyEngine.decide(report(), level, fullAuto)
            assertTrue("$level 档不得自动卸载", decision.action != DisposalAction.UNINSTALL)
        }
    }

    @Test
    fun `默认档（不传上下文）- 任何档位任何判定都不出现 UNINSTALL（N-VIR-006 钉死）`() {
        val all = ProtectionLevel.entries.flatMap { level ->
            ThreatVerdict.entries.map { v -> PolicyEngine.decide(report(decisive = true, verdict = v), level) }
        }
        assertTrue(all.none { it.action == DisposalAction.UNINSTALL })
        // 全部走旧签名（默认上下文）路径 —— 既有调用点行为不变
        val lockdown = PolicyEngine.decide(report(), ProtectionLevel.LOCKDOWN)
        assertEquals(DisposalAction.QUARANTINE, lockdown.action)
        assertTrue(lockdown.reason.contains("绝不自动卸载"))
    }

    @Test
    fun `白名单硬短路强于自动处置档 - 即使四条件齐备也 ALLOW（§5 第 3 条）`() {
        val decision = PolicyEngine.decide(report(whitelisted = true), ProtectionLevel.LOCKDOWN, fullAuto)
        assertEquals(DisposalAction.ALLOW, decision.action)
        assertFalse(decision.automatic)
    }

    @Test
    fun `候选计数语义 - null 与 2 同等对待，仅 1 为唯一（E2 fail-closed）`() {
        assertTrue(AutoDisposalContext(enabled = true, candidateCount = 1).candidateUnique)
        assertFalse(AutoDisposalContext(enabled = true, candidateCount = null).candidateUnique)
        assertFalse(AutoDisposalContext(enabled = true, candidateCount = 2).candidateUnique)
        assertFalse(AutoDisposalContext(enabled = true, candidateCount = 0).candidateUnique)
    }

    @Test
    fun `verdict 映射完整 - UNKNOWN 与 SUSPICIOUS 即使自动档也不卸载`() {
        assertEquals(
            DisposalAction.NOTIFY,
            PolicyEngine.decide(report(verdict = ThreatVerdict.UNKNOWN), ProtectionLevel.LOCKDOWN, fullAuto).action,
        )
        // 高置信可疑在 LOCKDOWN（≥ STRICT）阻断安装会话但不卸载（等待人工复核）
        assertEquals(
            DisposalAction.BLOCK,
            PolicyEngine.decide(report(verdict = ThreatVerdict.SUSPICIOUS), ProtectionLevel.LOCKDOWN, fullAuto).action,
        )
    }
}
