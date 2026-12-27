package com.abyss.plugin.virusguard.pipeline

import com.abyss.plugin.virusguard.engine.CircuitBreaker
import com.abyss.plugin.virusguard.engine.TokenBucket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** VirusTotal 云查毒：默认关闭不外传、只传哈希、限流与失败降级（绝不记 CLEAN 放行）。 */
class VirusTotalCloudCheckerTest {

    private val sha = "d".repeat(64)
    private fun subject(sha256: String = sha) = ScanSubject("/x.apk", sha256, "com.a", "e".repeat(64), 1L, requestedPermissions = emptySet())

    @Test
    fun `C1 - 未开启时恒 unavailable，不触发任何请求`() {
        var calls = 0
        val checker = VirusTotalCloudChecker({ "key" }, fetch = { _, _ -> calls++; null })
        checker.networkAvailable = true
        val r = checker.check(subject())
        assertEquals(1, r.size)
        assertEquals("cloud:unavailable", r[0].source)
        assertEquals(Verdict.UNKNOWN, r[0].severity)
        assertEquals(0, calls)
    }

    @Test
    fun `C2 - 报毒解析与判定口径`() {
        val stats = VirusTotalCloudChecker.parse(
            """{"data":{"id":"x","attributes":{"last_analysis_stats":{"harmless":60,"malicious":3,"suspicious":2,"undetected":5,"timeout":0}}}}""",
        )
        assertEquals(5, stats?.detected)
        assertEquals(70, stats?.total)
        assertNull(VirusTotalCloudChecker.parse("garbage"))
        assertNull(VirusTotalCloudChecker.parse("""{"data":{}}"""))
    }

    @Test
    fun `C3 - 只传哈希、结果进理由链、二次走缓存`() {
        val seen = mutableListOf<String>()
        val checker = VirusTotalCloudChecker(
            { "key" },
            bucket = TokenBucket(4, 1.0),
            breaker = CircuitBreaker(),
            fetch = { s, k -> seen += "$s:$k"; """{"data":{"attributes":{"last_analysis_stats":{"malicious":6,"suspicious":0,"harmless":60}}}}""" },
        )
        checker.enabled = true
        checker.networkAvailable = true
        val first = checker.check(subject())
        assertEquals(Verdict.MALICIOUS, first[0].severity)
        assertEquals("cloud:virustotal", first[0].source)
        val second = checker.check(subject())
        assertTrue(second[0].message.contains("缓存"))
        assertEquals(1, seen.size, "缓存命中不再外传")
        assertEquals("$sha:key", seen[0], "请求载荷只有 SHA-256 与 Key，不含任何内容")
    }

    @Test
    fun `C4 - 云端无响应 → UNKNOWN 降级（不静默放行）并触发熔断`() {
        val breaker = CircuitBreaker(failureThreshold = 2)
        val checker = VirusTotalCloudChecker(
            { "key" },
            bucket = TokenBucket(4, 1.0),
            breaker = breaker,
            fetch = { _, _ -> null },
        )
        checker.enabled = true
        checker.networkAvailable = true
        repeat(3) { i ->
            val r = checker.check(subject((i + 1).toString().padStart(64, '0')))
            assertEquals(Verdict.UNKNOWN, r[0].severity)
            assertEquals("cloud:unavailable", r[0].source)
        }
        assertEquals(CircuitBreaker.State.OPEN, breaker.state)
    }

    @Test
    fun `C5 - 报毒不足 5 家为 SUSPICIOUS，无报毒为 CLEAN 级理由`() {
        fun checker(body: String) = VirusTotalCloudChecker({ "key" }, fetch = { _, _ -> body }).apply {
            enabled = true; networkAvailable = true
        }
        val suspicious = checker("""{"data":{"attributes":{"last_analysis_stats":{"malicious":1,"suspicious":1,"harmless":60}}}}""").check(subject())
        assertEquals(Verdict.SUSPICIOUS, suspicious[0].severity)
        val clean = checker("""{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":60}}}}""").check(subject())
        assertEquals(Verdict.CLEAN, clean[0].severity)
    }
}
