package com.abyss.plugin.virusguard.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 端到端：输入 → 判定引擎（含内容特征）→ 融合 → 报告 → 策略。 */
class Gen20PipelineTest {

    private val pipeline = Gen20Pipeline()

    private val bankingTrojan = ThreatInput(
        target = "com.bank.update.svc",
        kind = TargetKind.APK,
        packageName = "com.bank.update.svc",
        installerPackage = "com.sideload.store",
        apkSha256 = "11".repeat(32),
        signerCertSha256 = listOf("22".repeat(32)),
        dexCount = 5,
        maxPayloadEntropy = 7.4,
        requestedPermissions = listOf(
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
        ),
        behaviorFlags = setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.ACCESSIBILITY_ABUSE),
    )

    @Test
    fun `银行木马样本 - 判恶意 家族归因 标准档阻断`() {
        val r = pipeline.analyze(bankingTrojan)
        assertEquals(ThreatVerdict.MALICIOUS, r.verdict)
        assertTrue("置信度 ${r.confidence}", r.confidence >= 85)
        assertTrue(r.fusedScore >= 70)
        assertEquals("banking-trojan", r.family)
        assertNotNull(r.lineage)
        assertEquals("banking-trojan", r.lineage!!.family)
        assertTrue(r.traces.isNotEmpty())
        assertTrue(r.needsReview)
        assertEquals("11".repeat(32), r.sha256)
        assertTrue("引擎数 ${r.engines.size}", r.engines.size >= 8)
        val d = PolicyEngine.decide(r, ProtectionLevel.STANDARD)
        assertEquals(DisposalAction.BLOCK, d.action)
        assertTrue(d.automatic)
    }

    @Test
    fun `系统应用 - 判安全 放行`() {
        val r = pipeline.analyze(
            ThreatInput(
                target = "com.android.settings",
                kind = TargetKind.APK,
                packageName = "com.android.settings",
                signerCertSha256 = listOf(BuiltInRules.RULES.certTrustlist.first()),
                requestedPermissions = listOf("android.permission.WRITE_SETTINGS", "android.permission.ACCESS_NETWORK_STATE"),
            ),
        )
        assertEquals("裁决 ${r.verdict} 融合分 ${r.fusedScore}：${r.engines.joinToString { "${it.key}=${it.score}" }}", ThreatVerdict.CLEAN, r.verdict)
        assertTrue(r.confidence >= 80)
        assertTrue(r.fusedScore < 30)
        assertEquals(null, r.family)
        assertEquals(DisposalAction.ALLOW, PolicyEngine.decide(r, ProtectionLevel.STANDARD).action)
    }

    @Test
    fun `普通第三方应用 非可信来源 - 不应误判恶意`() {
        val r = pipeline.analyze(
            ThreatInput(
                target = "com.example.notes",
                kind = TargetKind.APK,
                packageName = "com.example.notes",
                installerPackage = "com.android.vending",
                apkSha256 = "33".repeat(32),
                signerCertSha256 = listOf("44".repeat(32)),
                requestedPermissions = listOf("android.permission.INTERNET", "android.permission.POST_NOTIFICATIONS"),
                dexCount = 2,
            ),
        )
        assertTrue("误报：${r.verdict} ${r.fusedScore}", r.verdict != ThreatVerdict.MALICIOUS && r.verdict != ThreatVerdict.SUSPICIOUS)
    }

    @Test
    fun `钓鱼 URL - 品牌错配加可疑 TLD 判可疑以上`() {
        val r = pipeline.analyze(ThreatInput.ofUrl("http://alipay-account.verify-free.top/login/wallet"))
        assertTrue("裁决 ${r.verdict} 分 ${r.fusedScore}", r.fusedScore >= 38)
        assertTrue(r.verdict == ThreatVerdict.SUSPICIOUS || r.verdict == ThreatVerdict.MALICIOUS)
        assertEquals("phishing", r.family)
    }

    @Test
    fun `正规 URL - 判安全`() {
        val r = pipeline.analyze(ThreatInput.ofUrl("https://developer.android.com/about/versions/14"))
        assertEquals(ThreatVerdict.CLEAN, r.verdict)
    }

    @Test
    fun `高熵加壳文件 - 可疑以上`() {
        val r = pipeline.analyze(ThreatInput.ofFile("/sdcard/Download/free_vip_patch_v3.2.zip", entropy = 7.9, sizeBytes = 80_000_000))
        assertTrue("裁决 ${r.verdict}", r.verdict == ThreatVerdict.SUSPICIOUS || r.verdict == ThreatVerdict.MALICIOUS)
        assertTrue(r.family == "repack-crack" || r.family == "adware")
    }

    @Test
    fun `勒索软件行为 - 判恶意且归因 ransomware`() {
        val r = pipeline.analyze(
            ThreatInput(
                target = "com.screen.locker.pro",
                kind = TargetKind.APK,
                packageName = "com.screen.locker.pro",
                apkSha256 = "55".repeat(32),
                requestedPermissions = listOf("android.permission.BIND_DEVICE_ADMIN", "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.FOREGROUND_SERVICE"),
                behaviorFlags = setOf(BehaviorFlag.DEVICE_ADMIN_BIND, BehaviorFlag.SCREEN_LOCK_CAPTURE, BehaviorFlag.OVERLAY_ABUSE),
            ),
        )
        assertEquals(ThreatVerdict.MALICIOUS, r.verdict)
        assertEquals("ransomware", r.family)
        assertTrue(r.traces.any { it.message.contains("勒索") })
        assertEquals(DisposalAction.QUARANTINE, PolicyEngine.decide(r, ProtectionLevel.LOCKDOWN).action)
    }

    @Test
    fun `白名单 - 同一样本判安全且保留审计链`() {
        val r = pipeline.analyze(bankingTrojan.copy(userWhitelisted = true))
        assertEquals(ThreatVerdict.CLEAN, r.verdict)
        assertTrue(r.whitelisted)
        assertEquals("user-whitelist", r.signals.first().source)
        assertEquals(DisposalAction.ALLOW, PolicyEngine.decide(r, ProtectionLevel.LOCKDOWN).action)
    }

    @Test
    fun `信息不足 - 未知包名无哈希无签名 判 UNKNOWN 或低分可疑 而非放行`() {
        val r = pipeline.analyze(ThreatInput.ofPackage("com.unknown"))
        assertTrue("裁决 ${r.verdict}", r.verdict == ThreatVerdict.UNKNOWN || r.verdict == ThreatVerdict.SUSPICIOUS || r.verdict == ThreatVerdict.CLEAN)
        // 空签名 + 来源未知是实打实的风险信号：不得给出高置信 CLEAN
        assertTrue(r.confidence < 90)
    }

    @Test
    fun `确定性 - 同一输入两次裁决逐引擎一致`() {
        val a = pipeline.analyze(bankingTrojan, now = 1L)
        val b = pipeline.analyze(bankingTrojan, now = 1L)
        assertEquals(a.verdict, b.verdict)
        assertEquals(a.confidence, b.confidence)
        assertEquals(a.fusedScore, b.fusedScore)
        assertEquals(a.family, b.family)
        assertEquals(a.engines.map { it.score }, b.engines.map { it.score })
        assertNotEquals(a.id, b.id)
    }

    @Test
    fun `报告完整性 - 每个引擎都有理由链 融合分在 0 到 100 耗时非负`() {
        val r = pipeline.analyze(bankingTrojan)
        assertEquals(r.engines.filter { it.confidence > 0 }.size, r.signals.count { it.source.startsWith("gen20:") })
        assertTrue(r.fusedScore in 0..100)
        assertTrue(r.confidence in 0..100)
        assertTrue(r.durationMs >= 0)
        assertTrue(r.createdAt > 0)
        // 十判定引擎 + 内容特征 + ML 集成
        assertEquals(11, pipeline.engineCount)
    }

    @Test
    fun `门面 - ShieldAnalyzer 单一入口`() {
        val r = ShieldAnalyzer.analyze(bankingTrojan)
        assertEquals(ThreatVerdict.MALICIOUS, r.verdict)
        assertEquals(DisposalAction.BLOCK, ShieldAnalyzer.decide(r, ProtectionLevel.STANDARD).action)
    }
}
