package com.abyss.plugin.virusguard.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 工具层：布隆过滤器 / 编辑距离 / 模糊哈希 / 令牌桶 / 熔断器 / 确定性 PRNG / URL 词法解析。 */
class UtilTest {

    @Test
    fun `布隆过滤器 - 黑名单元素永不漏报`() {
        val items = (1..2000).map { sha256Hex("mal-$it") }.toSet()
        val bloom = BloomFilter.of(items)
        items.forEach { assertTrue("黑名单元素必须全部命中：$it", bloom.mightContain(it)) }
    }

    @Test
    fun `布隆过滤器 - 非黑名单元素假阳性率可控`() {
        val items = (1..2000).map { sha256Hex("mal-$it") }.toSet()
        val bloom = BloomFilter.of(items)
        val falsePositives = (1..5000).count { bloom.mightContain(sha256Hex("clean-$it")) }
        // 目标 1%；实测应远低于 5%（精确复核兜底，但假阳性不能失控）
        assertTrue("假阳性 $falsePositives/5000 过高", falsePositives < 250)
    }

    @Test
    fun `编辑距离 - 替换插入删除换位各计一步`() {
        assertEquals(0, EditDistance.distance("whatsapp", "whatsapp"))
        assertEquals(1, EditDistance.distance("whatsapp", "whatsappb"))
        assertEquals(1, EditDistance.distance("whatsapp", "whatsap"))
        assertEquals(1, EditDistance.distance("abcd", "abdc"))
        assertEquals(7, EditDistance.distance("com.icbc", "com.icbc.mobile"))
        assertEquals(100, EditDistance.similarity("", ""))
        assertEquals(0, EditDistance.similarity("abc", ""))
    }

    @Test
    fun `模糊哈希 - 局部改动的长串保持高相似 不同长串低相似`() {
        val base = "apk com.bank.update.svc send_sms receive_sms bind_accessibility_service system_alert_window sms_burst accessibility_abuse high_entropy payload_dex_struct"
        val variant = "apk com.bank.update.svc2 send_sms receive_sms bind_accessibility_service system_alert_window sms_burst accessibility_abuse high_entropy payload_dex_struct"
        val other = "url login verify secure account wallet phishing brand_mismatch punycode subdomain_depth keyword"
        val simVariant = FuzzyHash.similarity(FuzzyHash.of(base), FuzzyHash.of(variant))
        val simOther = FuzzyHash.similarity(FuzzyHash.of(base), FuzzyHash.of(other))
        assertTrue("变种相似度 $simVariant 应 ≥ 60", simVariant >= 60)
        assertTrue("无关相似度 $simOther 应 ≤ 40", simOther <= 40)
        assertEquals(0, FuzzyHash.similarity(FuzzyHash.of(base), FuzzyHash.of("short")))
    }

    @Test
    fun `模糊哈希 - 空输入签名与块大小差异`() {
        assertEquals("0::", FuzzyHash.of(""))
        val tiny = FuzzyHash.of("abc")
        val huge = FuzzyHash.of("x".repeat(5000))
        assertEquals(0, FuzzyHash.similarity(tiny, huge))
    }

    @Test
    fun `令牌桶 - 容量与补充速率`() {
        var now = 0L
        val bucket = TokenBucket(capacity = 2, refillPerSecond = 1.0, clock = { now })
        assertTrue(bucket.tryAcquire())
        assertTrue(bucket.tryAcquire())
        assertFalse("容量耗尽应拒绝", bucket.tryAcquire())
        now += 1000
        assertTrue("1 秒后补充 1 个令牌", bucket.tryAcquire())
        assertFalse(bucket.tryAcquire())
        now += 10_000
        assertEquals("补充不超过容量", 2, bucket.available())
    }

    @Test
    fun `熔断器 - 连续失败开路 冷却后半开 探测成功闭合`() {
        var now = 0L
        val breaker = CircuitBreaker(failureThreshold = 3, openMs = 30_000, clock = { now })
        assertEquals(CircuitBreaker.State.CLOSED, breaker.state)
        repeat(3) {
            assertTrue(breaker.allow())
            breaker.onFailure()
        }
        assertEquals(CircuitBreaker.State.OPEN, breaker.state)
        assertFalse("开路期间不放行", breaker.allow())
        now += 30_001
        assertTrue("冷却后放行一个探测", breaker.allow())
        assertFalse("半开期间第二个请求不放行", breaker.allow())
        breaker.onSuccess()
        assertEquals(CircuitBreaker.State.CLOSED, breaker.state)
    }

    @Test
    fun `熔断器 - 半开探测失败重新开路`() {
        var now = 0L
        val breaker = CircuitBreaker(failureThreshold = 1, openMs = 1000, clock = { now })
        breaker.allow()
        breaker.onFailure()
        assertEquals(CircuitBreaker.State.OPEN, breaker.state)
        now += 1001
        assertTrue(breaker.allow())
        breaker.onFailure()
        assertEquals(CircuitBreaker.State.OPEN, breaker.state)
    }

    @Test
    fun `确定性 PRNG - 同种子同序列 不同种子不同序列`() {
        val a = Mulberry32(42)
        val b = Mulberry32(42)
        val c = Mulberry32(43)
        repeat(8) { assertEquals(a.nextDouble(), b.nextDouble(), 0.0) }
        assertTrue((0 until 8).any { Mulberry32(42).nextInt(10) != Mulberry32(43).nextInt(10) })
        assertEquals(0x7f3a1b2c, Mulberry32.seedOf("7f3a1b2c00000000"))
    }

    @Test
    fun `URL 词法 - userinfo 戏法 可疑 TLD 与子域关键词`() {
        val f = UrlFeatures.parse(
            "http://youlong-sec.cn-login.verify-free.top/",
            brands = BuiltInRules.RULES.brandProfiles,
            suspiciousTlds = BuiltInRules.RULES.suspiciousTlds,
        )
        assertNotNull(f)
        f!!
        assertEquals("youlong-sec.cn-login.verify-free.top", f.host)
        assertTrue(f.hasSuspiciousTld)
        assertTrue(f.keywordInSubdomain)
        assertTrue(f.hyphensInHost >= 3)

        val at = UrlFeatures.parse(
            "http://google.com@evil.xyz/login",
            brands = BuiltInRules.RULES.brandProfiles,
            suspiciousTlds = BuiltInRules.RULES.suspiciousTlds,
        )!!
        assertTrue(at.hasAtSign)
        assertEquals("evil.xyz", at.host)
        assertTrue(at.brandMismatch)
        assertTrue(at.hasSuspiciousTld)

        val ip = UrlFeatures.parse("http://192.168.10.24/wallet")!!
        assertTrue(ip.hasIpLiteralHost)
        val puny = UrlFeatures.parse("http://xn--ggle-0nda.com/")!!
        assertTrue(puny.hasPunycode)
    }

    @Test
    fun `URL 词法 - 正规域名零风险特征`() {
        val f = UrlFeatures.parse(
            "https://www.github.com/abyss-tool/Abyss-Tools",
            brands = BuiltInRules.RULES.brandProfiles,
            suspiciousTlds = BuiltInRules.RULES.suspiciousTlds,
        )!!
        assertFalse(f.hasIpLiteralHost)
        assertFalse(f.hasPunycode)
        assertFalse(f.hasAtSign)
        assertFalse(f.hasSuspiciousTld)
        assertFalse(f.keywordInSubdomain)
        assertFalse(f.brandMismatch)
        assertNull(UrlFeatures.parse("   "))
    }

    @Test
    fun `URL 词法 - 品牌域名本尊不算错配`() {
        val f = UrlFeatures.parse(
            "https://www.alipay.com/account/login",
            brands = BuiltInRules.RULES.brandProfiles,
        )!!
        assertFalse(f.brandMismatch)
    }

    @Test
    fun `ThreatInput 工厂 - 包名退化`() {
        assertEquals("com.a.b", ThreatInput.ofPackage("com.a.b").effectivePackage)
        assertEquals("", ThreatInput.ofUrl("http://x.y").effectivePackage)
        assertEquals(TargetKind.FILE, ThreatInput.ofFile("/sdcard/a.zip").kind)
    }
}
