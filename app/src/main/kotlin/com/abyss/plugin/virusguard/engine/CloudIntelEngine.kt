package com.abyss.plugin.virusguard.engine

/**
 * 云情报引擎 —— 多引擎云查杀的本地调度层。
 *
 * 纪律（N-VIR-004 边界）：
 *  - 默认关闭：无 [CloudIntelSource] 即 offline，引擎以「无输入」退出融合；
 *  - 只传哈希：接口入参只有 SHA-256，不存在内容外传面；
 *  - 令牌桶限流 + 熔断器 + TTL 缓存：配额不被一次全盘扫描烧光，云端抖动
 *    不会拖垮本地判定；
 *  - 云不可用 → 退出融合（降级本地判定），**绝不记 0 分放行**。
 */
interface CloudIntelSource {
    val name: String

    /** 返回 null = 该路无响应 / 超时 / 额度耗尽（由引擎按失败处理）。 */
    fun query(sha256: String): CloudIntelResult?
}

data class CloudIntelResult(
    val detected: Boolean,
    val detectedBy: Int,
    val totalEngines: Int,
)

class CloudIntelEngine(
    private val sources: List<CloudIntelSource> = emptyList(),
    private val bucket: TokenBucket = TokenBucket(capacity = 4, refillPerSecond = 4.0 / 60),
    private val breaker: CircuitBreaker = CircuitBreaker(),
    private val cacheTtlMs: Long = 6 * 60 * 60 * 1000,
    private val cacheCapacity: Int = 256,
    private val clock: () -> Long = System::currentTimeMillis,
) : Engine {
    override val key = "cloud"
    override val label = "云情报"
    override val defaultWeight = 0.95

    private class CacheEntry(val at: Long, val result: CloudIntelResult, val note: String)

    private val cache = LinkedHashMap<String, CacheEntry>(32, 0.75f, true)

    val enabled: Boolean get() = sources.isNotEmpty()

    override fun applicable(input: ThreatInput): Boolean = enabled && !input.apkSha256.isNullOrBlank()

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val hash = input.apkSha256.orEmpty().trim().lowerNorm()
        synchronized(cache) { cache[hash] }?.let { entry ->
            if (clock() - entry.at <= cacheTtlMs) {
                return score(cloudScore(entry.result), "缓存命中；${entry.note}", 80)
            }
        }
        if (!breaker.allow()) {
            return score(0, "云情报熔断中（降级本地判定，不静默放行）", 0)
        }
        if (!bucket.tryAcquire()) {
            return score(0, "云情报限流（令牌桶耗尽，降级本地判定）", 0)
        }
        val results = sources.mapNotNull { s -> runCatching { s.query(hash) }.getOrNull() }
        if (results.isEmpty()) {
            breaker.onFailure()
            return score(0, "云情报无响应（${sources.size} 路均失败，降级本地判定）", 0)
        }
        breaker.onSuccess()
        val aggregate = CloudIntelResult(
            detected = results.any { it.detected },
            detectedBy = results.sumOf { it.detectedBy },
            totalEngines = results.sumOf { it.totalEngines },
        )
        val note = if (aggregate.detected) {
            "${results.size} 路云情报命中：${aggregate.detectedBy}/${aggregate.totalEngines} 引擎报毒"
        } else {
            "${results.size} 路云情报无报毒（${aggregate.totalEngines} 引擎）"
        }
        synchronized(cache) {
            cache[hash] = CacheEntry(clock(), aggregate, note)
            while (cache.size > cacheCapacity) cache.remove(cache.keys.first())
        }
        return score(cloudScore(aggregate), note, if (results.size >= 2) 90 else 70)
    }

    private fun cloudScore(result: CloudIntelResult): Int {
        if (result.totalEngines <= 0) return 0
        val ratio = result.detectedBy.toDouble() / result.totalEngines
        return clampScore(ratio * 110)
    }

    companion object {
        /** 默认形态：离线（云查询默认关闭）。 */
        fun offline(): CloudIntelEngine = CloudIntelEngine()
    }
}
