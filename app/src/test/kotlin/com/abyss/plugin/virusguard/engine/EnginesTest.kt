package com.abyss.plugin.virusguard.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 十引擎逐一验证：输入 → 评分 / 置信度 / 家族归因。 */
class EnginesTest {

    private val index = RuleIndex.of(BuiltInRules.RULES)
    private val P = "android.permission."

    private val bankingTrojan = ThreatInput(
        target = "com.bank.update.svc",
        kind = TargetKind.APK,
        packageName = "com.bank.update.svc",
        installerPackage = "com.some.store",
        apkSha256 = "11".repeat(32),
        signerCertSha256 = listOf("22".repeat(32)),
        requestedPermissions = listOf(
            P + "SEND_SMS", P + "RECEIVE_SMS", P + "BIND_ACCESSIBILITY_SERVICE",
            P + "SYSTEM_ALERT_WINDOW", P + "READ_PHONE_STATE",
        ),
        behaviorFlags = setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.ACCESSIBILITY_ABUSE),
    )

    private val systemApp = ThreatInput(
        target = "com.android.settings",
        kind = TargetKind.APK,
        packageName = "com.android.settings",
        installerPackage = null,
        signerCertSha256 = listOf(BuiltInRules.RULES.certTrustlist.first()),
        requestedPermissions = listOf(P + "WRITE_SETTINGS", P + "ACCESS_NETWORK_STATE"),
    )

    @Test
    fun `哈希引擎 - 黑名单命中 100 分且带家族归因`() {
        val hash = BuiltInRules.RULES.hashBlocklist.first()
        val s = HashEngine().evaluate(bankingTrojan.copy(apkSha256 = hash), index)
        assertEquals(100, s.score)
        assertEquals(100, s.confidence)
        assertEquals(BuiltInRules.RULES.hashFamilies[hash], s.family)
    }

    @Test
    fun `哈希引擎 - 无命中低分 无哈希则无输入 黑名单为空时弱信号`() {
        assertEquals(2, HashEngine().evaluate(bankingTrojan, index).score)
        assertFalse(HashEngine().applicable(bankingTrojan.copy(apkSha256 = null)))
        val weak = HashEngine().evaluate(bankingTrojan, RuleIndex.of(ShieldRules.EMPTY))
        assertTrue(weak.confidence < 50)
    }

    @Test
    fun `签名引擎 - 证书黑名单 包名黑名单 非可信来源 通配特征`() {
        val s = SignatureEngine().evaluate(bankingTrojan, index)
        assertTrue("总分 ${s.score} 应为满分", s.score >= 95)
        assertTrue(s.note.contains("非可信安装来源"))
        assertTrue(s.note.contains("通配特征命中 → banking-trojan"))
        assertEquals("banking-trojan", s.family)
        val cert = SignatureEngine().evaluate(bankingTrojan.copy(signerCertSha256 = listOf(BuiltInRules.RULES.certBlocklist.first())), index)
        assertTrue(cert.note.contains("签名证书指纹命中黑名单"))
        val empty = SignatureEngine().evaluate(bankingTrojan.copy(signerCertSha256 = emptyList(), installerPackage = "com.android.vending"), index)
        assertTrue(empty.note.contains("无有效签名"))
        assertTrue(empty.note.contains("安装来源可信"))
    }

    @Test
    fun `签名引擎 - 系统应用可信证书 平稳`() {
        val s = SignatureEngine().evaluate(systemApp, index)
        assertTrue(s.note.contains("可信发布者证书"))
        assertTrue("系统应用签名分 ${s.score} 应低", s.score < 20)
    }

    @Test
    fun `启发式 - 短信加无障碍组合命中高分`() {
        val s = HeuristicEngine().evaluate(bankingTrojan, index)
        assertTrue("启发式分 ${s.score} 应 ≥ 80", s.score >= 80)
        assertTrue(s.note.contains("短信 + 无障碍"))
        assertTrue(s.note.contains("悬浮窗 + 无障碍"))
    }

    @Test
    fun `启发式 - 品牌仿冒 标签命中与编辑距离`() {
        val label = HeuristicEngine().evaluate(ThreatInput.ofPackage("com.whatsapp.plus"), index)
        assertTrue(label.note.contains("仿冒品牌「whatsapp」"))
        val typo = HeuristicEngine().evaluate(ThreatInput.ofPackage("com.whatsappb"), index)
        assertTrue(typo.note.contains("仿冒品牌「whatsapp」"))
        val genuine = HeuristicEngine().evaluate(ThreatInput.ofPackage("com.whatsapp"), index)
        assertFalse(genuine.note.contains("仿冒品牌"))
        val googleApp = HeuristicEngine().evaluate(ThreatInput.ofPackage("com.android.google.camera"), index)
        assertFalse(googleApp.note.contains("仿冒品牌"))
    }

    @Test
    fun `启发式 - 结构异常加分 无权限清单降置信`() {
        val s = HeuristicEngine().evaluate(
            ThreatInput.ofPackage("com.example.app").copy(
                dexCount = 6, nativeLibCount = 10, assetDisguiseHits = 2, obfuscatorHits = 2, embeddedUrlCount = 12,
            ),
            index,
        )
        // 5 + 20(多 DEX) + 10(原生库) + 30(资产伪装) + 30(混淆) + 8(URL) = 103 → 截断 100
        assertEquals(100, s.score)
        assertEquals(60, s.confidence)
    }

    @Test
    fun `熵值引擎 - 阶梯阈值 大体积加成 无输入退出`() {
        val e = EntropyEngine()
        assertEquals(85, e.evaluate(ThreatInput.ofFile("a", entropy = 7.8), index).score)
        assertEquals(60, e.evaluate(ThreatInput.ofFile("a", entropy = 7.2), index).score)
        assertEquals(68, e.evaluate(ThreatInput.ofFile("a", entropy = 7.2, sizeBytes = 50_000_000), index).score)
        assertEquals(35, e.evaluate(ThreatInput.ofFile("a", entropy = 6.7), index).score)
        assertEquals(6, e.evaluate(ThreatInput.ofFile("a", entropy = 5.0), index).score)
        assertFalse(e.applicable(ThreatInput.ofFile("a")))
    }

    @Test
    fun `谱系引擎 - 银行木马归因到家族 系统应用无归因`() {
        val s = FuzzyHashEngine().evaluate(bankingTrojan, index)
        assertTrue("谱系相似度 ${s.similarity} 应 ≥ 40", (s.similarity ?: 0) >= 40)
        assertEquals("banking-trojan", s.family)
        assertTrue(s.score >= 40)
        val clean = FuzzyHashEngine().evaluate(systemApp, index)
        assertNull(clean.family)
        assertTrue(clean.score < 15)
    }

    @Test
    fun `谱系引擎 - 空规则集弱信号`() {
        val s = FuzzyHashEngine().evaluate(bankingTrojan, RuleIndex.of(ShieldRules.EMPTY))
        assertEquals(5, s.score)
        assertTrue(s.confidence < 50)
    }

    @Test
    fun `行为引擎 - 序列命中 无观测低置信 非序列中分`() {
        val b = BehaviorEngine()
        val hit = b.evaluate(bankingTrojan, index)
        assertTrue(hit.score >= 85)
        assertEquals("banking-trojan", hit.family)
        assertTrue(hit.note.contains("sms-intercept-forward"))
        val none = b.evaluate(systemApp, index)
        assertEquals(5, none.score)
        assertEquals(40, none.confidence)
        val partial = b.evaluate(systemApp.copy(behaviorFlags = setOf(BehaviorFlag.CLIPBOARD_POLL)), index)
        assertEquals(12, partial.score)
        assertFalse(b.applicable(ThreatInput.ofUrl("http://x.y")))
    }

    @Test
    fun `模拟引爆 - 勒索轨迹 权限推断轨迹 安 clean`() {
        val d = DetonationEngine()
        val ransom = ThreatInput.ofPackage("com.locker.x").copy(
            behaviorFlags = setOf(BehaviorFlag.DEVICE_ADMIN_BIND, BehaviorFlag.SCREEN_LOCK_CAPTURE, BehaviorFlag.OVERLAY_ABUSE),
        )
        val traces = d.inferTraces(ransom, BuiltInRules.RULES)
        assertTrue(traces.any { it.message.contains("勒索") })
        assertEquals("ransomware", traces.maxByOrNull { it.risk }?.family)
        val s = d.evaluate(ransom, index)
        assertTrue(s.score >= 80)
        assertEquals("ransomware", s.family)
        val permOnly = d.evaluate(bankingTrojan, index)
        assertTrue(permOnly.note.contains("短信权限 + 无障碍绑定"))
        val clean = d.evaluate(systemApp, index)
        assertEquals(5, clean.score)
        assertTrue(clean.note.contains("非真实沙箱"))
    }

    @Test
    fun `网络信誉 - 钓鱼 URL 高分 正规 URL 低分 不可解析 fail-closed`() {
        val n = NetworkRepEngine()
        val phishing = n.evaluate(ThreatInput.ofUrl("http://google.com@evil-account.verify-free.top/login?next=wallet"), index)
        assertTrue("钓鱼 URL 分 ${phishing.score} 应 ≥ 60", phishing.score >= 60)
        assertTrue(phishing.note.contains("userinfo"))
        assertTrue(phishing.note.contains("品牌错配"))
        val legit = n.evaluate(ThreatInput.ofUrl("https://www.github.com/abyss-tool/Abyss-Tools"), index)
        assertEquals(3, legit.score)
        val young = n.evaluate(ThreatInput.ofUrl("https://github.com/x").copy(domainAgeDays = 10), index)
        assertEquals(20, young.score)
        assertFalse(n.applicable(ThreatInput.ofPackage("com.a")))
        val bad = n.evaluate(ThreatInput.ofUrl("http://"), index)
        assertEquals(50, bad.score)
        assertTrue(bad.note.contains("无法解析"))
    }

    @Test
    fun `网络信誉 - 域名年龄与主机长度`() {
        val n = NetworkRepEngine()
        val aged = n.evaluate(ThreatInput.ofUrl("https://github.com/x").copy(domainAgeDays = 60), index)
        assertEquals(10, aged.score)
    }

    @Test
    fun `规则索引 - 同实例缓存 哈希布隆存在`() {
        assertTrue(RuleIndex.of(BuiltInRules.RULES) === RuleIndex.of(BuiltInRules.RULES))
        assertNotNull(index.hashBloom)
        val best = index.bestLineage(setOf("send", "sms", "receive", "bind", "accessibility", "service", "bank"), "")
        assertNotNull(best)
        assertEquals("banking-trojan", best!!.family)
    }

    @Test
    fun `云情报 - 默认离线无输入`() {
        val cloud = CloudIntelEngine.offline()
        assertFalse(cloud.enabled)
        assertFalse(cloud.applicable(bankingTrojan))
    }
}
