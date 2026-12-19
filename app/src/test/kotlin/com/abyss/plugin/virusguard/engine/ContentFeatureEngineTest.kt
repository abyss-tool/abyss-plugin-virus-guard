package com.abyss.plugin.virusguard.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 内容特征引擎 —— 打「改包名 / 改名 / 重签名」克隆体的判定测试。
 *
 * 每条用例对应一种真实对抗手法：克隆体换了包名、换了应用名、换了签名证书，
 * 哈希黑名单与证书黑名单同时失效 —— 只有内容条目本身还是母体的。
 */
class ContentFeatureEngineTest {

    private val engine = ContentFeatureEngine()
    private val rules = ShieldRules.builtin()

    private val malwareSeed: ContentSeed = rules.contentSeeds.first { it.legitSignerCertSha256 == null }
    private val repackageSeed: ContentSeed = rules.contentSeeds.first { it.legitSignerCertSha256 != null }

    /** 由种子哈希构造「母体内容」的指纹（夹具与规则同源，改规则不会漂移）。 */
    private fun profileOf(seed: ContentSeed, components: Set<String> = seed.componentClasses) = ContentProfile(
        dexEntries = seed.contentEntryHashes.take(3).mapIndexed { i, h ->
            DexEntry(if (i == 0) "classes.dex" else "classes${i + 1}.dex", 1024L * (i + 1), h)
        },
        assetEntries = seed.contentEntryHashes.drop(3).mapIndexed { i, h ->
            AssetEntry("assets/payload$i.bin", 512L * (i + 1), h)
        },
        componentClasses = components,
    )

    private val unknownSigner = "ab".repeat(32)

    private fun input(
        profile: ContentProfile?,
        pkg: String = "com.bank.update.svc",
        signer: String = unknownSigner,
    ) = ThreatInput(
        target = pkg,
        kind = TargetKind.APK,
        packageName = pkg,
        apkSha256 = "cd".repeat(32),
        signerCertSha256 = listOf(signer),
        contentProfile = profile,
    )

    @Test
    fun `无内容指纹 = 无输入（退出融合，不是干净）`() {
        val s = engine.evaluate(input(null), RuleIndex.of(rules))
        assertEquals(0, s.confidence)
        assertFalse(s.decisive)
    }

    @Test
    fun `改包名 + 改名 + 重签名的克隆体仍被内容指纹定性`() {
        val renamed = profileOf(malwareSeed, components = setOf("com.evil.clone.Home", "com.evil.clone.Relay"))
        val s = engine.evaluate(input(renamed, pkg = "com.evil.clone"), RuleIndex.of(rules))
        assertTrue("内容相似度应达定性线 → ${s.note}", s.decisive)
        assertTrue("分值应达决定性证据线（≥80）→ ${s.score}", s.score >= VerdictReport.DECISIVE_MIN_SCORE)
        assertEquals("banking-trojan", s.family)
        assertTrue(s.note.contains("内容相似"))
    }

    @Test
    fun `内容摘要精确命中 = 100 分决定性证据`() {
        val profile = profileOf(malwareSeed)
        val digestSeed = ContentSeed(family = "exact-family", contentDigest = profile.contentDigest)
        val custom = rules.copy(contentSeeds = listOf(digestSeed))
        val s = engine.evaluate(input(profile), RuleIndex.of(custom))
        assertTrue(s.decisive)
        assertEquals(100, s.score)
        assertEquals("exact-family", s.family)
    }

    @Test
    fun `重打包正版 - 内容像正版但签名不是官方 = 决定性重打包克隆`() {
        val s = engine.evaluate(input(profileOf(repackageSeed), pkg = "com.whatsapp.clone"), RuleIndex.of(rules))
        assertTrue("重打包克隆应定性 → ${s.note}", s.decisive)
        assertTrue(s.note.contains("重打包克隆"))
        assertNotNull(s.family)
    }

    @Test
    fun `正版签名 + 内容一致 = 正常升级，不定性`() {
        val legit = repackageSeed.legitSignerCertSha256!!.chunked(2).joinToString(":")
        val s = engine.evaluate(input(profileOf(repackageSeed), signer = legit), RuleIndex.of(rules))
        assertFalse("正版签名不得被判重打包 → ${s.note}", s.decisive)
        assertTrue(s.note.contains("正版"))
    }

    @Test
    fun `少量条目重合 = 巧合（公共库），绝不单独定性`() {
        val partial = ContentProfile(
            dexEntries = listOf(DexEntry("classes.dex", 10L, malwareSeed.contentEntryHashes.first())),
        )
        val s = engine.evaluate(input(partial), RuleIndex.of(rules))
        assertFalse("单条目重合不得定性 → ${s.note}", s.decisive)
        assertTrue("巧合只给弱信号 → ${s.score}", s.score < 38)
    }

    @Test
    fun `内容命中走完整管线 = MALICIOUS 且置信度不被低信息引擎稀释`() {
        val report = Gen20Pipeline().analyze(
            input(
                profileOf(malwareSeed, components = setOf("com.evil.clone.Home")),
                pkg = "com.evil.clone",
            ),
            rules,
        )
        assertEquals(ThreatVerdict.MALICIOUS, report.verdict)
        assertTrue("决定性证据应在报告中", report.hasDecisiveEvidence)
        assertTrue("决定性证据下置信度 ≥ 92 → ${report.confidence}", report.confidence >= 92)
    }

    @Test
    fun `内容特征库为空 = 弱信号（不把没有规则当成安全）`() {
        val s = engine.evaluate(input(profileOf(malwareSeed)), RuleIndex.of(ShieldRules.EMPTY))
        assertFalse(s.decisive)
        assertTrue("无规则时置信度应压低 → ${s.confidence}", s.confidence < 60)
    }

    @Test
    fun `内容摘要稳定可复算（跨进程一致）`() {
        val a = ContentProfiles.ofEntries(dex = mapOf("classes.dex" to ByteArray(5)))
        val b = ContentProfiles.ofEntries(dex = mapOf("classes.dex" to ByteArray(5)))
        assertEquals(a.contentDigest, b.contentDigest)
        assertEquals(a.structureDigest, b.structureDigest)
        assertTrue(WhitelistLedger.isCertSha256(a.contentDigest))
    }
}
