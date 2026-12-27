package com.abyss.plugin.virusguard.pipeline

import com.abyss.plugin.virusguard.engine.CircuitBreaker
import com.abyss.plugin.virusguard.engine.TokenBucket
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.intOrNull
import java.net.HttpURLConnection
import java.net.URL

/**
 * 云查询检查器（N-VIR-002 priority=30；N-VIR-004 VirusTotal 云查询的实现面）。
 *
 * 边界（N-VIR-004 FR-001/FR-002，规格硬约束）：
 *  - **默认关闭**：`enabled=false` 时恒返回 "cloud:unavailable"，不外传任何内容；
 *  - **只传哈希**：请求路径里只有 SHA-256，不存在内容外传面；
 *  - 令牌桶限流（4 req/min）+ 熔断器 + TTL 缓存：一次全盘扫描不会烧光全天配额，
 *    云端抖动不会拖垮本地判定；
 *  - 云不可用 → 返回 UNKNOWN 理由（**绝不记 CLEAN 放行**），本地判定照常。
 */
interface CloudChecker : VerdictChecker {
    /** 用户是否启用云查询（UI 开关控制，默认 false）。 */
    var enabled: Boolean

    /** 本次调用的网络状态，由调用方在 scan 前设置。 */
    var networkAvailable: Boolean
}

/** 默认云查询占位：始终返回一条 "cloud:unavailable" 的 UNKNOWN 理由。 */
class CloudUnavailableChecker : CloudChecker {
    override val priority: Int = PRIORITY
    override val name: String = "cloud"

    override var enabled: Boolean = false
    override var networkAvailable: Boolean = false

    override fun check(subject: ScanSubject): List<VerdictReason> {
        val msg = when {
            !enabled -> "云查毒未开启（用户未授权外传哈希）"
            !networkAvailable -> "云查毒失败：网络不可达"
            else -> "云查毒未配置查询实现"
        }
        return listOf(
            VerdictReason(
                source = "cloud:unavailable",
                severity = Verdict.UNKNOWN,
                message = msg,
                detail = "enabled=$enabled network=$networkAvailable",
            ),
        )
    }

    companion object {
        const val PRIORITY = 30
    }
}

/**
 * VirusTotal 云查毒（N-VIR-004；API v3 `GET /api/v3/files/{sha256}`）。
 *
 * 纯 JVM：HTTP 经 [fetch] 注入（单测用桩，生产用 [defaultFetch]），限流 / 熔断 /
 * 缓存复用 engine 层的 [TokenBucket] / [CircuitBreaker]。判定口径：任一引擎报毒即
 * SUSPICIOUS；≥ 5 家报毒 MALICIOUS；0 家报毒且总数 > 0 才给出 "cloud:clean" 的
 * CLEAN 级理由（它不会把管线整体判成 CLEAN —— 只抵消 "云不可达" 的 UNKNOWN）。
 */
class VirusTotalCloudChecker(
    private val apiKeyProvider: () -> String?,
    private val bucket: TokenBucket = TokenBucket(capacity = 4, refillPerSecond = 4.0 / 60),
    private val breaker: CircuitBreaker = CircuitBreaker(),
    private val fetch: (sha256: String, apiKey: String) -> String? = ::defaultFetch,
    private val cacheTtlMs: Long = 6 * 60 * 60 * 1000,
    private val clock: () -> Long = System::currentTimeMillis,
) : CloudChecker {
    override val priority: Int = PRIORITY
    override val name: String = "cloud:virustotal"

    override var enabled: Boolean = false
    override var networkAvailable: Boolean = false

    private class CacheEntry(val at: Long, val stats: Stats)
    private val cache = LinkedHashMap<String, CacheEntry>(32, 0.75f, true)

    internal data class Stats(val malicious: Int, val suspicious: Int, val total: Int) {
        val detected: Int get() = malicious + suspicious
    }

    override fun check(subject: ScanSubject): List<VerdictReason> {
        if (!enabled) {
            return unavailable("云查毒未开启（用户未授权外传哈希）")
        }
        if (!networkAvailable) {
            return unavailable("云查毒失败：网络不可达")
        }
        val apiKey = apiKeyProvider()?.takeIf { it.isNotBlank() }
            ?: return unavailable("云查毒未配置 API Key")

        val sha = subject.sha256.lowercase()
        synchronized(cache) { cache[sha] }?.let { entry ->
            if (clock() - entry.at <= cacheTtlMs) return reasons(entry.stats, cached = true)
        }
        if (!breaker.allow()) return unavailable("云情报熔断中（降级本地判定）")
        if (!bucket.tryAcquire()) return unavailable("云情报限流（令牌桶耗尽，降级本地判定）")

        val stats = runCatching { parse(fetch(sha, apiKey)) }.getOrNull()
        if (stats == null) {
            breaker.onFailure()
            return unavailable("云查毒无响应（降级本地判定，不静默放行）")
        }
        breaker.onSuccess()
        synchronized(cache) {
            cache[sha] = CacheEntry(clock(), stats)
            while (cache.size > CACHE_CAPACITY) cache.remove(cache.keys.first())
        }
        return reasons(stats, cached = false)
    }

    private fun reasons(stats: Stats, cached: Boolean): List<VerdictReason> {
        if (stats.total <= 0) return unavailable("云查毒返回了空结果")
        val verdict = when {
            stats.malicious >= MALICIOUS_ENGINES -> Verdict.MALICIOUS
            stats.detected > 0 -> Verdict.SUSPICIOUS
            else -> Verdict.CLEAN
        }
        val note = when (verdict) {
            Verdict.CLEAN -> "云查毒无报毒（${stats.total} 家引擎）"
            else -> "云查毒报毒：${stats.detected}/${stats.total} 家引擎"
        }
        return listOf(
            VerdictReason(
                source = "cloud:virustotal",
                severity = verdict,
                message = note + if (cached) "（缓存）" else "",
                detail = "malicious=${stats.malicious}; suspicious=${stats.suspicious}; total=${stats.total}",
            ),
        )
    }

    private fun unavailable(message: String): List<VerdictReason> = listOf(
        VerdictReason(source = "cloud:unavailable", severity = Verdict.UNKNOWN, message = message),
    )

    companion object {
        const val PRIORITY = 30
        private const val CACHE_CAPACITY = 256
        private const val MALICIOUS_ENGINES = 5
        private val json = Json { ignoreUnknownKeys = true }

        /** 解析 VirusTotal v3 文件报告的 `last_analysis_stats`；任何结构问题返回 null。 */
        internal fun parse(body: String?): Stats? {
            if (body.isNullOrBlank()) return null
            return runCatching {
                val stats = json.parseToJsonElement(body).jsonObject["data"]?.jsonObject
                    ?.get("attributes")?.jsonObject?.get("last_analysis_stats")?.jsonObject ?: return null
                fun Int(key: String) = stats[key]?.jsonPrimitive?.intOrNull ?: 0
                val s = Stats(Int("malicious"), Int("suspicious"), stats.keys.sumOf { Int(it) })
                s
            }.getOrNull()
        }

        /** 生产 HTTP：只传哈希；30 秒超时；非 2xx / 无 body 返回 null。 */
        @Suppress("HttpUrlsUsage")
        internal fun defaultFetch(sha256: String, apiKey: String): String? = runCatching {
            val conn = URL("https://www.virustotal.com/api/v3/files/$sha256").openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = 15_000
                conn.readTimeout = 15_000
                conn.setRequestProperty("x-apikey", apiKey)
                conn.setRequestProperty("Accept", "application/json")
                if (conn.responseCode !in 200..299) return null
                conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }
}
