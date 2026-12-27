package com.abyss.plugin.virusguard.pipeline

import java.util.concurrent.ConcurrentHashMap

/**
 * 单条本地特征（N-VIR-003 FR-001/FR-002）。
 *
 * sha256 必须为 64 字符小写十六进制（与 [ScanSubject.sha256] 同一规范）。
 *
 * @property name 特征名（如 ClamAV 家族的 `Win.Trojan.Xxx-1`），用于展示与审计。
 * @property severity 命中后的严重度，默认 MALICIOUS（本地特征库为权威恶意特征）。
 */
data class SignatureEntry(
    val sha256: String,
    val name: String,
    val severity: Verdict = Verdict.MALICIOUS,
) {
    init {
        require(isValidSha256(sha256)) { "非法 sha256（须 64 字符小写十六进制）：$sha256" }
        require(name.isNotBlank()) { "特征名不得为空" }
    }

    companion object {
        fun isValidSha256(value: String): Boolean =
            value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }
    }
}

/**
 * 特征库分片存储抽象（N-VIR-003 FR-002）。
 *
 * 按 sha256 前 [SignatureDatabase.SHARD_PREFIX_LEN] 位十六进制切成若干分片，查找时只读取
 * 命中的单个分片（300MB 全量库对移动端内存是重负担）。实现必须是纯 JVM、不做网络 IO。
 */
interface SignatureShardStore {
    fun shardPrefixes(): Set<String>
    fun readShard(prefix: String): List<SignatureEntry>
    fun writeShard(prefix: String, entries: List<SignatureEntry>)
    fun removeShard(prefix: String)
    fun removeAll()
}

/** 内存分片存储：单测与默认实现用，行为与文件实现一致（纯 JVM）。 */
class InMemorySignatureShardStore : SignatureShardStore {
    private val shards = ConcurrentHashMap<String, List<SignatureEntry>>()

    override fun shardPrefixes(): Set<String> = shards.keys.toSet()
    override fun readShard(prefix: String): List<SignatureEntry> = shards[prefix] ?: emptyList()
    override fun writeShard(prefix: String, entries: List<SignatureEntry>) {
        shards[prefix] = entries.toList()
    }
    override fun removeShard(prefix: String) {
        shards.remove(prefix)
    }
    override fun removeAll() {
        shards.clear()
    }
}

/**
 * 版本化本地签名库（N-VIR-003 FR-001/FR-002/FR-004）。
 *
 * - FR-001：库带 SemVer 版本号与更新时间戳，供差量链做 from/to 衔接；
 * - FR-002：查找只加载命中分片（惰性缓存）；
 * - FR-004：暴露 [freshness] 供上层判断是否过期并显著提示。
 */
class SignatureDatabase(
    val dbVersion: String,
    val updatedAtMs: Long,
    private val shardStore: SignatureShardStore,
) {
    private val shardCache = ConcurrentHashMap<String, List<SignatureEntry>>()

    init {
        require(SemVer.parse(dbVersion) != null) { "特征库版本必须是合法 SemVer：$dbVersion" }
    }

    /**
     * 按 sha256 查找特征；只读取命中分片。输入大小写不敏感；非法 sha256 直接返回 null，
     * 不抛异常（扫描路径不应因脏输入中断）。
     */
    fun lookup(sha256: String): SignatureEntry? {
        val normalized = sha256.lowercase().trim()
        if (!SignatureEntry.isValidSha256(normalized)) return null
        return loadShard(shardKey(normalized)).firstOrNull { it.sha256 == normalized }
    }

    fun contains(sha256: String): Boolean = lookup(sha256) != null

    /** 加载单个分片（带缓存）。分片号 = 规范化 sha256 的前两位。 */
    fun loadShard(prefix: String): List<SignatureEntry> =
        shardCache.computeIfAbsent(prefix) { shardStore.readShard(it).toList() }

    /** 清空分片缓存：差量更新写入新分片后调用，确保后续查找读到新数据。 */
    fun refreshCache() {
        shardCache.clear()
    }

    fun shardCount(): Int = shardStore.shardPrefixes().size

    /** 全量条目数（UI 展示用，会遍历分片；扫描路径不走这里）。 */
    fun entryCount(): Int = shardStore.shardPrefixes().sumOf { shardStore.readShard(it).size }

    fun freshness(nowMs: Long, policy: FreshnessPolicy = FreshnessPolicy()): FreshnessAssessment =
        SignatureFreshnessEvaluator.evaluate(updatedAtMs, nowMs, policy)

    companion object {
        /** 分片前缀长度（sha256 前 N 位十六进制）。 */
        const val SHARD_PREFIX_LEN = 2

        fun shardKey(sha256: String): String = sha256.lowercase().trim().take(SHARD_PREFIX_LEN)
    }
}

/**
 * 本地特征库检查器（N-VIR-003，接入判定管线）。
 *
 * priority=15：排在哈希黑名单（10）之后、本地启发式规则（20）之前。
 *  - 命中特征 → 返回 severity=MALICIOUS 理由，命中即触发管线短路；
 *  - 库过期 / 从未更新 → 额外返回一条 severity=UNKNOWN 理由，避免用过期库给出可信 CLEAN；
 *  - 未命中且库新鲜 → 返回空。
 */
class SignatureDbChecker(
    private val database: SignatureDatabase,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val policy: FreshnessPolicy = FreshnessPolicy(),
) : VerdictChecker {
    override val priority: Int = PRIORITY
    override val name: String = "signature-db"

    override fun check(subject: ScanSubject): List<VerdictReason> {
        val reasons = mutableListOf<VerdictReason>()

        val entry = database.lookup(subject.sha256)
        if (entry != null) {
            reasons += VerdictReason(
                source = "signature-db:${entry.name}",
                severity = entry.severity,
                message = "命中本地特征库：${entry.name}",
                detail = "sha256=${subject.sha256}; db=${database.dbVersion}",
            )
        }

        val freshness = database.freshness(nowMsProvider(), policy)
        if (freshness.freshness == SignatureFreshness.EXPIRED ||
            freshness.freshness == SignatureFreshness.UNKNOWN
        ) {
            reasons += VerdictReason(
                source = "signature-db:stale",
                severity = Verdict.UNKNOWN,
                message = freshness.message,
                detail = "freshness=${freshness.freshness}; ageDays=${freshness.ageDays}",
            )
        }

        return reasons
    }

    companion object {
        const val PRIORITY = 15
    }
}

/**
 * 本地特征库新鲜度（N-VIR-003 FR-004）。
 *
 *  - FRESH：距上次成功更新在 [FreshnessPolicy.maxFreshDays] 之内；
 *  - STALE：超过新鲜阈值但未达过期阈值；
 *  - EXPIRED：超过过期阈值，威胁识别可能失效；
 *  - UNKNOWN：从未成功更新（updatedAtMs <= 0），等同于无可用库。
 */
enum class SignatureFreshness { FRESH, STALE, EXPIRED, UNKNOWN }

/** 新鲜度阈值策略：[maxStaleDays] 必须 >= [maxFreshDays]。 */
data class FreshnessPolicy(
    val maxFreshDays: Int = DEFAULT_MAX_FRESH_DAYS,
    val maxStaleDays: Int = DEFAULT_MAX_STALE_DAYS,
) {
    init {
        require(maxFreshDays >= 0) { "maxFreshDays 必须非负：$maxFreshDays" }
        require(maxStaleDays >= maxFreshDays) { "maxStaleDays($maxStaleDays) 必须 >= maxFreshDays($maxFreshDays)" }
    }

    companion object {
        const val DEFAULT_MAX_FRESH_DAYS = 7
        const val DEFAULT_MAX_STALE_DAYS = 30
    }
}

/** 新鲜度评估结果：[ageDays] 为距上次更新的整天数；UNKNOWN 时为 -1。 */
data class FreshnessAssessment(
    val freshness: SignatureFreshness,
    val ageDays: Long,
    val message: String,
)

/**
 * 新鲜度评估器（纯 JVM）。天数按整天向下取整；时钟回拨（now < updated）按 0 天处理，
 * 绝不产出负数天数。
 */
object SignatureFreshnessEvaluator {
    const val MS_PER_DAY: Long = 86_400_000L

    fun evaluate(
        updatedAtMs: Long,
        nowMs: Long,
        policy: FreshnessPolicy = FreshnessPolicy(),
    ): FreshnessAssessment {
        if (updatedAtMs <= 0L) {
            return FreshnessAssessment(
                freshness = SignatureFreshness.UNKNOWN,
                ageDays = -1L,
                message = "本地特征库尚未成功更新过，请先联网更新特征库",
            )
        }
        val rawAgeMs = nowMs - updatedAtMs
        val ageDays = if (rawAgeMs <= 0L) 0L else rawAgeMs / MS_PER_DAY
        return when {
            ageDays <= policy.maxFreshDays -> FreshnessAssessment(
                freshness = SignatureFreshness.FRESH,
                ageDays = ageDays,
                message = if (ageDays == 0L) "本地特征库为最新（今日已更新）" else "本地特征库较新（${ageDays} 天前更新）",
            )
            ageDays <= policy.maxStaleDays -> FreshnessAssessment(
                freshness = SignatureFreshness.STALE,
                ageDays = ageDays,
                message = "本地特征库已偏旧（${ageDays} 天前更新），建议尽快联网更新",
            )
            else -> FreshnessAssessment(
                freshness = SignatureFreshness.EXPIRED,
                ageDays = ageDays,
                message = "本地特征库已过期（${ageDays} 天前更新），威胁识别可能失效，请尽快更新",
            )
        }
    }
}
