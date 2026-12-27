package com.abyss.plugin.virusguard.guard

import com.abyss.plugin.virusguard.engine.EngineScore
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.Severity
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.engine.VerdictReport
import com.abyss.plugin.virusguard.pipeline.HashBlacklistChecker
import com.abyss.plugin.virusguard.pipeline.ScanSubject
import com.abyss.plugin.virusguard.pipeline.SignatureDatabase
import com.abyss.plugin.virusguard.pipeline.SignatureDbChecker
import com.abyss.plugin.virusguard.pipeline.SignatureEntry
import com.abyss.plugin.virusguard.pipeline.InMemorySignatureShardStore
import com.abyss.plugin.virusguard.pipeline.UserAllowlistChecker
import com.abyss.plugin.virusguard.pipeline.VerdictPipeline
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * 统一裁决器：宿主管线证据必须按「取更严」合并进 Gen-20 报告，且决定性证据不被稀释。
 * Gen-20 侧用桩（固定 CLEAN 报告）隔离被测逻辑。
 */
class UnifiedScannerTest {

    private val sha = "a".repeat(64)
    private val signer = "b".repeat(64)

    private fun cleanGen20(input: ThreatInput): VerdictReport = VerdictReport(
        id = "t", target = input.target, kind = input.kind, verdict = ThreatVerdict.CLEAN, confidence = 88, fusedScore = 8,
        family = null, lineage = null, sha256 = input.apkSha256 ?: "", engines = listOf(
            EngineScore("heuristic", "启发式分析", 6, "平稳", 0.8, 80),
        ),
        signals = emptyList(), traces = emptyList(), whitelisted = false, durationMs = 1, createdAt = 0L,
    )

    private fun subject(sha256: String = sha) = ScanSubject(
        apkPath = "/data/app/x/base.apk", sha256 = sha256, packageName = "com.evil.app", signerSha256 = signer,
        fileSizeBytes = 10_000L, requestedPermissions = setOf("android.permission.BIND_ACCESSIBILITY_SERVICE"),
    )

    private fun input() = ThreatInput(target = "com.evil.app", kind = com.abyss.plugin.virusguard.engine.TargetKind.APK, apkSha256 = sha)

    @Test
    fun `U1 - 特征库命中 → 统一 MALICIOUS 且宿主证据为决定性引擎`() {
        val db = SignatureDatabase("1.0.0", System.currentTimeMillis(), InMemorySignatureShardStore().apply {
            writeShard("aa", listOf(SignatureEntry(sha, "Win.Trojan.Test-1")))
        })
        val scanner = UnifiedScanner(VerdictPipeline(listOf(SignatureDbChecker(db)))) { input, _ -> cleanGen20(input) }
        val u = scanner.scan(input(), subject(), null, ProtectionLevel.STANDARD)
        assertEquals(ThreatVerdict.MALICIOUS, u.report.verdict)
        assertTrue(u.report.hasDecisiveEvidence)
        assertEquals(100, u.report.fusedScore)
        assertTrue(u.report.confidence >= 92)
        assertEquals("Win.Trojan.Test-1", u.report.family)
        assertTrue(u.report.signals.first().source == "host-decisive")
        assertTrue(u.decision.automatic, "标准档恶意样本应阻断进行中的安装会话")
    }

    @Test
    fun `U2 - 宿主哈希白名单命中 → 视同白名单 CLEAN`() {
        val allow = UserAllowlistChecker().apply { add(sha) }
        val scanner = UnifiedScanner(VerdictPipeline(listOf(allow))) { input, _ -> cleanGen20(input) }
        val u = scanner.scan(input(), subject(), null, ProtectionLevel.STANDARD)
        assertTrue(u.report.whitelisted)
        assertEquals(ThreatVerdict.CLEAN, u.report.verdict)
        assertEquals(com.abyss.plugin.virusguard.engine.DisposalAction.ALLOW, u.decision.action)
    }

    @Test
    fun `U3 - 宿主 SUSPICIOUS 而 Gen-20 CLEAN → 升为 SUSPICIOUS（宁严勿漏）`() {
        val black = HashBlacklistChecker().apply { add("c".repeat(64), "家族") }
        // 本地规则：悬浮窗 + 静默安装 → SUSPICIOUS
        val subject = subject().copy(requestedPermissions = setOf("android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES"))
        val scanner = UnifiedScanner(VerdictPipeline(listOf(black, com.abyss.plugin.virusguard.pipeline.LocalRuleChecker()))) { input, _ -> cleanGen20(input) }
        val u = scanner.scan(input(), subject, null, ProtectionLevel.STANDARD)
        assertEquals(ThreatVerdict.SUSPICIOUS, u.report.verdict)
        assertEquals(45, u.report.fusedScore)
        assertFalse(u.report.hasDecisiveEvidence)
        assertEquals(com.abyss.plugin.virusguard.engine.DisposalAction.NOTIFY, u.decision.action)
    }

    @Test
    fun `U4 - 宿主 UNKNOWN 理由只进理由链不改结论`() {
        val db = SignatureDatabase("0.0.0", 0L, InMemorySignatureShardStore()) // 从未更新 → stale UNKNOWN 理由
        val scanner = UnifiedScanner(VerdictPipeline(listOf(SignatureDbChecker(db)))) { input, _ -> cleanGen20(input) }
        val u = scanner.scan(input(), subject(), null, ProtectionLevel.STANDARD)
        assertEquals(ThreatVerdict.CLEAN, u.report.verdict)
        assertTrue(u.report.signals.any { it.source == "host:signature-db:stale" && it.severity == Severity.UNKNOWN })
    }

    @Test
    fun `U5 - Gen-20 已判 MALICIOUS 时宿主只追加理由不降级`() {
        val db = SignatureDatabase("1.0.0", System.currentTimeMillis(), InMemorySignatureShardStore())
        val scanner = UnifiedScanner(VerdictPipeline(listOf(SignatureDbChecker(db)))) { input, _ ->
            cleanGen20(input).copy(verdict = ThreatVerdict.MALICIOUS, fusedScore = 90, confidence = 95)
        }
        val u = scanner.scan(input(), subject(), null, ProtectionLevel.BASIC)
        assertEquals(ThreatVerdict.MALICIOUS, u.report.verdict)
        assertEquals(90, u.report.fusedScore)
        assertEquals(com.abyss.plugin.virusguard.engine.DisposalAction.NOTIFY, u.decision.action, "基础档仅提示")
    }

    @Test
    fun `U6 - 无 APK 摘要（安装广播早期）时宿主管线跳过，Gen-20 原样返回`() {
        val scanner = UnifiedScanner(VerdictPipeline(listOf(HashBlacklistChecker()))) { input, _ -> cleanGen20(input) }
        val u = scanner.scan(input().copy(apkSha256 = null), null, null, ProtectionLevel.STANDARD)
        assertNotNull(u.host == null)
        assertEquals(ThreatVerdict.CLEAN, u.report.verdict)
        assertEquals(1, u.report.engines.size)
    }

    @Test
    fun `U7 - 证书白名单短路高于宿主黑名单（N-WL-001：用户显式信任不被威胁源推翻）`() {
        val black = HashBlacklistChecker().apply { add(sha, "家族") }
        val scanner = UnifiedScanner(VerdictPipeline(listOf(black))) { input, _ ->
            cleanGen20(input).copy(whitelisted = true, verdict = ThreatVerdict.CLEAN)
        }
        val u = scanner.scan(input(), subject(), null, ProtectionLevel.LOCKDOWN)
        assertTrue(u.report.whitelisted)
        assertEquals(ThreatVerdict.CLEAN, u.report.verdict)
        assertTrue(u.report.signals.any { it.source == "host:blacklist" }, "黑名单命中仍留痕供审计")
    }
}
