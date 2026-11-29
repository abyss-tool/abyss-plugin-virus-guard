package com.abyss.plugin.virusguard.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 云情报调度：聚合 / 缓存 / 限流 / 熔断 / 无响应降级。 */
class CloudIntelEngineTest {

    private class FakeSource(
        override val name: String,
        private val result: CloudIntelResult?,
        var calls: Int = 0,
    ) : CloudIntelSource {
        override fun query(sha256: String): CloudIntelResult? {
            calls++
            return result
        }
    }

    private val input = ThreatInput.ofPackage("com.evil.x", sha256 = "ab".repeat(32))

    @Test
    fun `多路聚合 - 报毒率映射分数 命中缓存后不再请求`() {
        var now = 0L
        val a = FakeSource("A", CloudIntelResult(detected = true, detectedBy = 12, totalEngines = 70))
        val b = FakeSource("B", CloudIntelResult(detected = false, detectedBy = 0, totalEngines = 30))
        val cloud = CloudIntelEngine(sources = listOf(a, b), clock = { now })
        val s = cloud.evaluate(input, RuleIndex.of(ShieldRules.EMPTY))
        // 报毒率 12% × 1.1 放大 = 13
        assertEquals(13, s.score)
        assertEquals(90, s.confidence)
        assertTrue(s.note.contains("12/100 引擎报毒"))
        now += 1000
        val cached = cloud.evaluate(input, RuleIndex.of(ShieldRules.EMPTY))
        assertTrue(cached.note.contains("缓存命中"))
        assertEquals(1, a.calls)
        assertEquals(1, b.calls)
    }

    @Test
    fun `缓存过期后重新查询`() {
        var now = 0L
        val a = FakeSource("A", CloudIntelResult(detected = false, detectedBy = 0, totalEngines = 10))
        val cloud = CloudIntelEngine(sources = listOf(a), cacheTtlMs = 1000, clock = { now })
        cloud.evaluate(input, RuleIndex.of(ShieldRules.EMPTY))
        now += 1001
        cloud.evaluate(input, RuleIndex.of(ShieldRules.EMPTY))
        assertEquals(2, a.calls)
    }

    @Test
    fun `令牌桶耗尽 - 退出融合而非记 0 分放行`() {
        var now = 0L
        val a = FakeSource("A", CloudIntelResult(detected = false, detectedBy = 0, totalEngines = 10))
        val cloud = CloudIntelEngine(
            sources = listOf(a),
            bucket = TokenBucket(capacity = 1, refillPerSecond = 0.001, clock = { now }),
            clock = { now },
        )
        assertEquals(70, cloud.evaluate(input, RuleIndex.of(ShieldRules.EMPTY)).confidence)
        val limited = cloud.evaluate(input.copy(apkSha256 = "cd".repeat(32)), RuleIndex.of(ShieldRules.EMPTY))
        assertEquals(0, limited.confidence)
        assertTrue(limited.note.contains("限流"))
    }

    @Test
    fun `无响应触发熔断 开路期间不再放行 冷却后半开成功闭合`() {
        var now = 0L
        var respond = false
        val a = object : CloudIntelSource {
            override val name = "A"
            override fun query(sha256: String): CloudIntelResult? =
                if (respond) CloudIntelResult(false, 0, 10) else null
        }
        val breaker = CircuitBreaker(failureThreshold = 2, openMs = 1000, clock = { now })
        val cloud = CloudIntelEngine(
            sources = listOf(a),
            bucket = TokenBucket(capacity = 10, refillPerSecond = 100.0, clock = { now }),
            breaker = breaker,
            clock = { now },
        )
        val idx = RuleIndex.of(ShieldRules.EMPTY)
        val r1 = cloud.evaluate(input, idx)
        assertEquals(0, r1.confidence)
        assertTrue(r1.note.contains("无响应"))
        cloud.evaluate(input.copy(apkSha256 = "ef".repeat(32)), idx)
        assertEquals(CircuitBreaker.State.OPEN, breaker.state)
        val open = cloud.evaluate(input.copy(apkSha256 = "01".repeat(32)), idx)
        assertEquals(0, open.confidence)
        assertTrue(open.note.contains("熔断"))
        now += 1001
        respond = true
        val half = cloud.evaluate(input.copy(apkSha256 = "02".repeat(32)), idx)
        assertEquals(70, half.confidence)
        assertEquals(CircuitBreaker.State.CLOSED, breaker.state)
    }

    @Test
    fun `引擎自身异常 - 源抛异常按无响应处理`() {
        val boom = object : CloudIntelSource {
            override val name = "boom"
            override fun query(sha256: String): CloudIntelResult = error("network down")
        }
        val cloud = CloudIntelEngine(sources = listOf(boom))
        val s = cloud.evaluate(input, RuleIndex.of(ShieldRules.EMPTY))
        assertEquals(0, s.confidence)
        assertTrue(s.note.contains("无响应"))
    }

    @Test
    fun `云分 - 报毒率越高分越高 无报毒为零分`() {
        val many = FakeSource("A", CloudIntelResult(detected = true, detectedBy = 60, totalEngines = 70))
        val few = FakeSource("A", CloudIntelResult(detected = true, detectedBy = 2, totalEngines = 70))
        val manyScore = CloudIntelEngine(sources = listOf(many)).evaluate(input, RuleIndex.of(ShieldRules.EMPTY)).score
        val fewScore = CloudIntelEngine(sources = listOf(few)).evaluate(input, RuleIndex.of(ShieldRules.EMPTY)).score
        assertEquals(94, manyScore)
        assertEquals(3, fewScore)
        assertTrue(manyScore > fewScore)
    }
}
