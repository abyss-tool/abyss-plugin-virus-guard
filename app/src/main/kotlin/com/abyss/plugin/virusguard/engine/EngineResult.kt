package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

/** 信号严重度（与裁决阈值同刻度：≥65 恶意 / ≥38 可疑 / 其余安全）。 */
@Serializable
enum class Severity { CLEAN, SUSPICIOUS, MALICIOUS, UNKNOWN }

/** Gen-20 裁决结论。 */
@Serializable
enum class ThreatVerdict { CLEAN, SUSPICIOUS, MALICIOUS, UNKNOWN }

/** 单引擎评分（0-100 风险度）+ 引擎自报置信度（0 = 无输入，退出融合）。 */
@Serializable
data class EngineScore(
    val key: String,
    val label: String,
    val score: Int,
    val note: String,
    val weight: Double,
    val confidence: Int,
    val family: String? = null,
    /** 谱系相似度（仅谱系引擎填写，0..100）。 */
    val similarity: Int? = null,
    /**
     * 决定性证据（哈希 / 证书 / 包名黑名单与通配特征命中）：真实 AV 语义里
     * 「签名命中即定性」—— 不允许被低信息引擎（无权限清单、无行为观测）稀释。
     */
    val decisive: Boolean = false,
)

/** 判定理由链上的一条信号（给「为什么」一个可读答案）。 */
@Serializable
data class Signal(
    val source: String,
    val severity: Severity,
    val message: String,
    val weight: Double,
)

/** 模拟引爆轨迹（静态特征 → 动态行为的推断记录，非真实沙箱，如实标注）。 */
@Serializable
data class Trace(
    val source: String,
    val message: String,
    val risk: Int,
    val family: String?,
)

/** 多态谱系归因结果。 */
@Serializable
data class LineageMatch(val family: String, val similarity: Int)

/**
 * 完整判定报告 —— 可审计：每个引擎的评分、权重、置信度，理由链，引爆轨迹，
 * 融合分与最终置信度全部落盘，任何一个裁决都能被逐引擎回放。
 */
@Serializable
data class VerdictReport(
    val id: String,
    val target: String,
    val kind: TargetKind,
    val verdict: ThreatVerdict,
    val confidence: Int,
    val fusedScore: Int,
    val family: String?,
    val lineage: LineageMatch?,
    val sha256: String,
    val engines: List<EngineScore>,
    val signals: List<Signal>,
    val traces: List<Trace>,
    val whitelisted: Boolean,
    val durationMs: Long,
    val createdAt: Long,
) {
    /** 是否需要人工处置（UNKNOWN 也算 —— fail-closed：不知道 ≠ 没事）。 */
    val needsReview: Boolean
        get() = verdict == ThreatVerdict.MALICIOUS || verdict == ThreatVerdict.SUSPICIOUS || verdict == ThreatVerdict.UNKNOWN

    /**
     * 决定性证据命中（签名 / 哈希 / 黑名单引擎 decisive 且分数达定性线）——
     * 自动卸载四条件之一（§4）：名称单信号不得单独定性，卸载必须由它背书。
     */
    val hasDecisiveEvidence: Boolean
        get() = engines.any { it.decisive && it.score >= DECISIVE_MIN_SCORE }

    companion object {
        /** 决定性证据的定性线（与 FusionEngine 决定性提升的下限一致）。 */
        const val DECISIVE_MIN_SCORE: Int = 80
    }
}

/**
 * 判定引擎契约。
 *
 * [applicable] = false 表示「本引擎对此输入无话可说」，管线直接跳过 —— 它
 * 不会以 0 分进入融合（0 分是「安全」的结论，无输入不是）。引擎内部异常由
 * 管线兜底为 confidence=0 的失败记录：引擎挂了不会变成放行。
 */
interface Engine {
    val key: String
    val label: String
    val defaultWeight: Double

    fun applicable(input: ThreatInput): Boolean

    fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore

    /** 构造本引擎评分的便捷函数（置信度 0 = 无输入）。 */
    fun score(
        score: Int,
        note: String,
        confidence: Int,
        family: String? = null,
        similarity: Int? = null,
        decisive: Boolean = false,
    ): EngineScore = EngineScore(key, label, score.coerceIn(0, 100), note, defaultWeight, confidence.coerceIn(0, 100), family, similarity, decisive)
}
