package com.abyss.plugin.virusguard.data

import com.abyss.plugin.virusguard.engine.EngineScore
import com.abyss.plugin.virusguard.engine.PolicyEngine
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.engine.VerdictReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 自动卸载落地与恢复码撤回（N-VIR-007 / C5 —— §8.3 夹具⑨）。
 *
 * 「恢复码不是文案」：卸载必先落快照隔离记录；冷却窗口内凭码可查可撤；
 * 窗口外拒绝；无码无记录即无卸载（账实一致）。
 */
class UninstallSnapshotTest {

    private var now = 2_000_000L
    private val stores = InMemoryStores()
    private val repo = ShieldRepository(stores, stores, stores, stores, stores, clock = { now })

    private val report = VerdictReport(
        id = "r-1", target = "com.bank.update.svc", kind = TargetKind.APK,
        verdict = ThreatVerdict.MALICIOUS, confidence = 96, fusedScore = 93,
        family = "trojan", lineage = null, sha256 = "11".repeat(32),
        engines = listOf(EngineScore("sig", "签名引擎", 93, "证书黑名单命中", 1.0, 100, null, null, true)),
        signals = emptyList(), traces = emptyList(),
        whitelisted = false, durationMs = 2, createdAt = 1_999_000L,
    )

    private val snapshot = ShieldRepository.UninstallSnapshot(
        packageName = "com.bank.update.svc",
        apkSnapshotPath = "vault/com.bank.update.svc.apk",
        signerSha256 = "22".repeat(32),
        recoveryCode = "RC-2026-A1B2",
        ruleGeneration = 7L,
    )

    @Test
    fun `自动卸载落地 - 快照隔离记录 + UNINSTALLED 事件 + 扫描记录三账齐`() {
        val eventId = repo.recordAutoUninstall(report, snapshot)
        assertTrue(eventId > 0)

        val record = repo.recoveryRecord("RC-2026-A1B2")
        assertNotNull(record)
        assertEquals("com.bank.update.svc", record?.packageName)
        assertEquals(QuarantineMethod.VAULT_FILE, record?.method)
        assertEquals("vault/com.bank.update.svc.apk", record?.apkSnapshotPath)
        assertEquals("22".repeat(32), record?.signerSha256)
        assertEquals(7L, record?.ruleGeneration)

        val event = repo.events().first { it.id == eventId }
        assertEquals(EventAction.UNINSTALLED, event.action)
        assertTrue(event.title.contains("已自动卸载"))
        assertTrue(event.detail.contains("四条件"))
        assertEquals(1, repo.recentScans().size)
    }

    @Test
    fun `恢复码撤回 - 冷却窗口内有效（恢复码不是文案）`() {
        val eventId = repo.recordAutoUninstall(report, snapshot)
        now += 60 * 60 * 1000 // +1h（窗口内）
        assertTrue(repo.restoreByRecoveryCode("RC-2026-A1B2"))
        // 撤回后：事件迁移 ALLOWED、隔离记录不再活跃
        assertEquals(EventAction.ALLOWED, repo.events().first { it.id == eventId }.action)
        assertTrue(repo.activeQuarantine().none { it.recoveryCode == "RC-2026-A1B2" })
    }

    @Test
    fun `冷却窗口 24 小时 - 过期拒绝撤回（处置的可撤回性有边界）`() {
        repo.recordAutoUninstall(report, snapshot)
        now += ShieldRepository.RECOVERY_WINDOW_MS + 1
        assertFalse(repo.restoreByRecoveryCode("RC-2026-A1B2"))
    }

    @Test
    fun `未知恢复码或无码记录 - 拒绝（fail-closed 不猜测）`() {
        assertFalse(repo.restoreByRecoveryCode("RC-NOT-EXIST"))
        repo.recordAutoUninstall(report, snapshot)
        assertFalse(repo.restoreByRecoveryCode("RC-OTHER"))
        // 同一码不可重复撤回（记录已 restored）
        assertTrue(repo.restoreByRecoveryCode("RC-2026-A1B2"))
        assertFalse(repo.restoreByRecoveryCode("RC-2026-A1B2"))
    }

    @Test
    fun `策略联动 - 四条件齐备裁决 UNINSTALL 才可落地（门面不越权）`() {
        val auto = com.abyss.plugin.virusguard.engine.AutoDisposalContext(
            enabled = true, candidateCount = 1, snapshotAvailable = true,
        )
        val decision = PolicyEngine.decide(report, ProtectionLevel.LOCKDOWN, auto)
        assertEquals(com.abyss.plugin.virusguard.engine.DisposalAction.UNINSTALL, decision.action)
        // 默认档对照：同一报告在默认档绝不产生 UNINSTALL
        val defaultDecision = PolicyEngine.decide(report, ProtectionLevel.LOCKDOWN)
        assertEquals(com.abyss.plugin.virusguard.engine.DisposalAction.QUARANTINE, defaultDecision.action)
    }

    @Test
    fun `快照字段经记录层往返不丢（InMemoryStores 与契约一致）`() {
        repo.recordAutoUninstall(report, snapshot)
        val record = repo.recoveryRecord("RC-2026-A1B2")
        assertNotNull(record)
        assertEquals(snapshot.recoveryCode, record?.recoveryCode)
        assertEquals(snapshot.apkSnapshotPath, record?.apkSnapshotPath)
        assertEquals(snapshot.signerSha256, record?.signerSha256)
        assertEquals(snapshot.ruleGeneration, record?.ruleGeneration)
    }
}
