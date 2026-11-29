package com.abyss.plugin.virusguard.engine

import com.abyss.plugin.virusguard.verdict.VerdictEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 融合裁决 / ML 集成 / 策略映射。 */
class FusionPolicyTest {

    private fun es(key: String, score: Int, conf: Int = 80, weight: Double = 1.0, family: String? = null) =
        EngineScore(key, key, score, "n", weight, conf, family)

    private val input = ThreatInput.ofPackage("com.example.target")

    @Test
    fun `融合 - 全引擎高危判恶意且置信度不低于 85`() {
        val r = FusionEngine().fuse(
            input,
            listOf(es("hash", 100, 100), es("sig", 95), es("heur", 90), es("beh", 85), es("cloud", 92, 90, 0.95)),
            "00".repeat(32),
        )
        assertEquals(ThreatVerdict.MALICIOUS, r.verdict)
        assertTrue(r.confidence >= 85)
        assertTrue(r.fusedScore >= 85)
        assertEquals(5, r.signals.size)
        assertEquals(Severity.MALICIOUS, r.signals.first().severity)
    }

    @Test
    fun `融合 - 全引擎低分判安全`() {
        val r = FusionEngine().fuse(
            input,
            listOf(es("hash", 2, 65), es("sig", 6), es("heur", 5), es("beh", 5, 40), es("lineage", 6)),
            "00".repeat(32),
        )
        assertEquals(ThreatVerdict.CLEAN, r.verdict)
        assertTrue(r.confidence >= 80)
        assertTrue(r.fusedScore < 20)
    }

    @Test
    fun `融合 - 中间分判可疑`() {
        val r = FusionEngine().fuse(input, listOf(es("a", 45), es("b", 50), es("c", 42)), "00".repeat(32))
        assertEquals(ThreatVerdict.SUSPICIOUS, r.verdict)
        assertTrue(r.confidence in 45..90)
    }

    @Test
    fun `融合 - 无输入引擎权重为零 信号不足 fail-closed 为 UNKNOWN`() {
        val r = FusionEngine().fuse(input, listOf(es("hash", 0, 0), es("sig", 0, 0)), "00".repeat(32))
        assertEquals(ThreatVerdict.UNKNOWN, r.verdict)
        assertTrue(r.signals.first().message.contains("fail-closed"))
        assertEquals(0.0, r.totalWeight, 0.0)
    }

    @Test
    fun `融合 - 目标过短直接 UNKNOWN 绝不当 CLEAN`() {
        val r = FusionEngine().fuse(ThreatInput.ofPackage("ab"), listOf(es("a", 0, 90)), "00".repeat(32))
        assertEquals(ThreatVerdict.UNKNOWN, r.verdict)
    }

    @Test
    fun `融合 - 同输入同裁决 确定性可复现`() {
        val engines = listOf(es("hash", 30), es("sig", 48), es("heur", 55), es("ml", 44))
        val a = FusionEngine().fuse(input, engines, "11".repeat(32))
        val b = FusionEngine().fuse(input, engines, "11".repeat(32))
        assertEquals(a.fusedScore, b.fusedScore)
        assertEquals(a.confidence, b.confidence)
        assertEquals(a.verdict, b.verdict)
    }

    @Test
    fun `融合 - 置信度按引擎自报置信加权 低置信引擎话语权小`() {
        val lowConf = FusionEngine().fuse(input, listOf(es("clean", 0, 10), es("evil", 100, 100)), "00".repeat(32))
        assertTrue("低置信引擎不应稀释高危结论：${lowConf.fusedScore}", lowConf.fusedScore >= 85)
        assertEquals(ThreatVerdict.MALICIOUS, lowConf.verdict)
    }

    @Test
    fun `融合 - 引擎互相矛盾时置信度下降`() {
        val agree = FusionEngine().fuse(input, listOf(es("a", 90), es("b", 88), es("c", 92)), "00".repeat(32))
        val conflict = FusionEngine().fuse(input, listOf(es("a", 100), es("b", 5), es("c", 95)), "00".repeat(32))
        assertTrue("矛盾场景置信度应更低", conflict.confidence < agree.confidence)
    }

    @Test
    fun `融合 - 白名单优先于一切规则`() {
        val r = FusionEngine().fuse(
            input.copy(userWhitelisted = true),
            listOf(es("hash", 100, 100, family = "banking-trojan"), es("sig", 95)),
            "00".repeat(32),
        )
        assertEquals(ThreatVerdict.CLEAN, r.verdict)
        assertEquals(97, r.confidence)
        assertEquals("user-whitelist", r.signals.first().source)
        assertEquals(null, r.family)
    }

    @Test
    fun `融合 - 决定性证据不被低信息引擎稀释`() {
        val r = FusionEngine().fuse(
            input,
            listOf(es("sig", 80, 75).copy(decisive = true), es("heur", 5), es("beh", 5, 40), es("det", 5), es("ml", 20)),
            "00".repeat(32),
        )
        assertEquals(ThreatVerdict.MALICIOUS, r.verdict)
        assertTrue("决定性证据下融合分不得低于证据分：${r.fusedScore}", r.fusedScore >= 80)
        assertTrue(r.confidence >= 92)
        assertEquals("decisive", r.signals.first().source)
    }

    @Test
    fun `融合 - 白名单高于决定性证据`() {
        val r = FusionEngine().fuse(
            input.copy(userWhitelisted = true),
            listOf(es("sig", 80, 75).copy(decisive = true, family = "banking-trojan")),
            "00".repeat(32),
        )
        assertEquals(ThreatVerdict.CLEAN, r.verdict)
        assertTrue(r.fusedScore <= 15)
        assertNull(r.family)
    }

    @Test
    fun `融合 - 家族取权重最高者`() {
        val r = FusionEngine().fuse(
            input,
            listOf(es("hash", 100, 100, 1.0, "ransomware"), es("sig", 90, 80, 0.9, "banking-trojan"), es("ml", 80)),
            "00".repeat(32),
        )
        assertEquals("ransomware", r.family)
    }

    @Test
    fun `ML - 输入越危险输出越高 单调性`() {
        val ml = MlEngine()
        val low = ml.evaluate(
            ThreatInput.ofPackage("com.clean.app").copy(installerPackage = "com.android.vending", signerCertSha256 = listOf("aa".repeat(32))),
            listOf(es("hash", 2, 65), es("sig", 6), es("heur", 5), es("beh", 5, 40), es("lineage", 6)),
        )
        val mid = ml.evaluate(
            ThreatInput.ofPackage("com.some.app").copy(requestedPermissions = listOf("android.permission.SEND_SMS")),
            listOf(es("hash", 10, 65), es("sig", 30), es("heur", 45), es("beh", 12), es("lineage", 40)),
        )
        val high = ml.evaluate(
            ThreatInput.ofPackage("com.bank.update.svc").copy(
                requestedPermissions = listOf("android.permission.SEND_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
                behaviorFlags = setOf(BehaviorFlag.SMS_BURST),
            ),
            listOf(es("hash", 100, 100), es("sig", 100), es("heur", 95), es("beh", 90), es("lineage", 70), es("detonation", 90)),
        )
        assertTrue("${low.score} < ${mid.score}", low.score < mid.score)
        assertTrue("${mid.score} < ${high.score}", mid.score < high.score)
        assertTrue(high.score >= 90)
        assertTrue(low.score <= 10)
        assertTrue(high.note.contains("RiskNet-20"))
        assertEquals(18, ml.features(input, emptyList()).size)
    }

    @Test
    fun `ML - 无输入维度填先验 0_5 不适用维度填 0`() {
        val ml = MlEngine()
        val f = ml.features(input, emptyList())
        assertEquals("不适用引擎应为 0", 0.0, f[0], 0.0)
        val g = ml.features(input, listOf(es("hash", 0, 0), es("signature", 30, 80)))
        assertEquals("适用但无输入应为 0.5", 0.5, g[0], 0.0)
        assertEquals(0.3, g[1], 0.0)
    }

    private val maliciousReport = VerdictReport(
        id = "r1", target = "com.evil", kind = TargetKind.APK, verdict = ThreatVerdict.MALICIOUS,
        confidence = 93, fusedScore = 88, family = "banking-trojan", lineage = null, sha256 = "00",
        engines = emptyList(), signals = emptyList(), traces = emptyList(), whitelisted = false, durationMs = 1, createdAt = 0,
    )

    @Test
    fun `策略 - 恶意样本 档位递进 基础提示 标准严格阻断 封锁隔离`() {
        val basic = PolicyEngine.decide(maliciousReport, ProtectionLevel.BASIC)
        assertEquals(DisposalAction.NOTIFY, basic.action)
        assertFalse(basic.automatic)
        assertTrue(basic.reason.contains("不会静默卸载"))
        val standard = PolicyEngine.decide(maliciousReport, ProtectionLevel.STANDARD)
        assertEquals(DisposalAction.BLOCK, standard.action)
        assertTrue(standard.automatic)
        assertEquals(DisposalAction.BLOCK, PolicyEngine.decide(maliciousReport, ProtectionLevel.STRICT).action)
        val lockdown = PolicyEngine.decide(maliciousReport, ProtectionLevel.LOCKDOWN)
        assertEquals(DisposalAction.QUARANTINE, lockdown.action)
        assertTrue(lockdown.reason.contains("绝不自动卸载"))
        assertTrue(listOf(basic, standard, lockdown).all { it.legacy == VerdictEngine.Verdict.REVIEW })
    }

    @Test
    fun `策略 - 可疑样本 严格档需高置信才阻断`() {
        val suspicious = maliciousReport.copy(verdict = ThreatVerdict.SUSPICIOUS, confidence = 60)
        assertEquals(DisposalAction.NOTIFY, PolicyEngine.decide(suspicious, ProtectionLevel.STANDARD).action)
        assertEquals(DisposalAction.NOTIFY, PolicyEngine.decide(suspicious, ProtectionLevel.STRICT).action)
        assertEquals(DisposalAction.BLOCK, PolicyEngine.decide(suspicious.copy(confidence = 80), ProtectionLevel.STRICT).action)
        assertEquals(VerdictEngine.Verdict.NOTIFY, PolicyEngine.decide(suspicious, ProtectionLevel.BASIC).legacy)
    }

    @Test
    fun `策略 - UNKNOWN 任何档位都不放行 CLEAN 放行 白名单放行`() {
        val unknown = maliciousReport.copy(verdict = ThreatVerdict.UNKNOWN)
        ProtectionLevel.entries.forEach { level ->
            val d = PolicyEngine.decide(unknown, level)
            assertTrue("UNKNOWN 在 ${level.label} 档不得 ALLOW", d.action != DisposalAction.ALLOW)
            assertEquals(VerdictEngine.Verdict.REVIEW, d.legacy)
        }
        val clean = PolicyEngine.decide(maliciousReport.copy(verdict = ThreatVerdict.CLEAN), ProtectionLevel.LOCKDOWN)
        assertEquals(DisposalAction.ALLOW, clean.action)
        assertEquals(VerdictEngine.Verdict.TRUSTED, clean.legacy)
        val white = PolicyEngine.decide(maliciousReport.copy(whitelisted = true), ProtectionLevel.LOCKDOWN)
        assertEquals(DisposalAction.ALLOW, white.action)
    }

    @Test
    fun `策略 - 不存在任何自动卸载路径`() {
        val all = ProtectionLevel.entries.flatMap { level ->
            ThreatVerdict.entries.map { v -> PolicyEngine.decide(maliciousReport.copy(verdict = v), level) }
        }
        assertTrue(all.all { it.action != DisposalAction.ALLOW || it.legacy == VerdictEngine.Verdict.TRUSTED })
        assertTrue(all.none { it.reason.contains("自动卸载") && !it.reason.contains("绝不") })
    }
}
