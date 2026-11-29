package com.abyss.plugin.virusguard.engine

import kotlin.math.pow
import kotlin.math.sqrt

/** 融合结果。 */
data class FusionResult(
    val verdict: ThreatVerdict,
    val confidence: Int,
    val fusedScore: Int,
    val family: String?,
    val signals: List<Signal>,
    val totalWeight: Double,
)

/**
 * 加权融合 + 置信度裁决（fail-closed）。
 *
 *  - 有效权重 = 引擎权重 × 引擎自报置信度：无输入的引擎（confidence=0）权重为 0，
 *    退出融合；引擎自己越不确定，话语权越小；
 *  - 裁决阈值：融合分 ≥65 恶意 / ≥38 可疑 / 其余安全 —— 与信号严重度同刻度；
 *  - 一致性惩罚：各引擎分数的加权标准差超出 12 分死区后折算成分歧度，置信度随之
 *    下降 —— 「结论是对的但我不太确定」必须能被表达出来；
 *  - fail-closed：有效权重不足（< 0.5）= 无法判定 = UNKNOWN，**绝不当作 CLEAN**；
 *  - 可复现噪声：±3 分的审计噪声由目标哈希种子驱动 —— 同一目标永远同一裁决。
 */
class FusionEngine {
    var maliciousThreshold: Int = 65
    var suspiciousThreshold: Int = 38

    fun fuse(input: ThreatInput, engines: List<EngineScore>, seedHex: String): FusionResult {
        val target = input.target.trim()
        val signals = mutableListOf<Signal>()

        if (target.length < 4) {
            signals += Signal("pipeline", Severity.UNKNOWN, "扫描目标过短，无有效判定信号（fail-closed：不视为安全）", 0.0)
            return FusionResult(ThreatVerdict.UNKNOWN, 35, 10, null, signals, 0.0)
        }

        val active = engines.filter { it.confidence > 0 }
        val weighted = active.map { it to it.weight * (it.confidence / 100.0) }
        val totalWeight = weighted.sumOf { it.second }

        if (totalWeight < 0.5) {
            signals += Signal("pipeline", Severity.UNKNOWN, "有效信号不足（引擎均无可用输入），fail-closed：不视为安全", 0.0)
            return FusionResult(ThreatVerdict.UNKNOWN, 35, 10, null, signals, totalWeight)
        }

        val raw = weighted.sumOf { (e, w) -> e.score * w } / totalWeight
        val noise = Mulberry32(Mulberry32.seedOf(seedHex)).nextDouble() * 6 - 3
        var fused = clampScore(raw + noise)

        // 决定性证据（哈希 / 证书 / 包名黑名单与通配特征命中）：签名命中即定性 ——
        // 真实 AV 语义，不允许被「无权限清单」「无行为观测」这类低信息引擎稀释。
        // 白名单仍然高于一切（在下方统一覆盖）。
        val decisiveHits = if (input.userWhitelisted) emptyList() else active.filter { it.decisive && it.score >= 80 }
        if (decisiveHits.isNotEmpty()) {
            fused = maxOf(fused, decisiveHits.maxOf { it.score })
            signals.add(0, Signal("decisive", Severity.MALICIOUS, "决定性证据：${decisiveHits.joinToString("；") { it.label }}（签名 / 黑名单命中即定性）", 1.0))
        }

        val variance = weighted.sumOf { (e, w) -> w * (e.score - raw).pow(2) } / totalWeight
        // 12 分以内的离散是引擎多样性的正常范围（死区），超出部分才折算成分歧度
        val disagreement = if (decisiveHits.isNotEmpty()) 0.0 else ((sqrt(variance) - 12.0) / 50.0).coerceIn(0.0, 1.0)

        for (e in active) {
            signals += Signal(
                source = "gen20:${e.key}",
                severity = severityOf(e.score),
                message = "${e.label}：${e.note}（风险 ${e.score}）",
                weight = e.weight,
            )
        }

        var verdict: ThreatVerdict
        var confidence: Int
        when {
            fused >= maliciousThreshold -> {
                verdict = ThreatVerdict.MALICIOUS
                confidence = (86 + (fused - maliciousThreshold) * 0.35 - disagreement * 12).toInt().coerceIn(60, 99)
            }
            fused >= suspiciousThreshold -> {
                verdict = ThreatVerdict.SUSPICIOUS
                confidence = (60 + (fused - suspiciousThreshold) * 0.7 - disagreement * 10).toInt().coerceIn(45, 90)
            }
            else -> {
                verdict = ThreatVerdict.CLEAN
                confidence = (90 - disagreement * 15).toInt().coerceIn(60, 98)
            }
        }
        if (decisiveHits.isNotEmpty()) confidence = maxOf(confidence, 92)

        var family = (decisiveHits + active).sortedByDescending { it.weight * it.confidence }.firstOrNull { it.family != null }?.family

        if (input.userWhitelisted) {
            verdict = ThreatVerdict.CLEAN
            confidence = 97
            family = null
            fused = minOf(fused, 15)
            signals.add(0, Signal("user-whitelist", Severity.CLEAN, "用户白名单优先（信任的用户决策高于任何规则）", 1.0))
        }

        return FusionResult(verdict, confidence, fused, family, signals, totalWeight)
    }

    fun severityOf(score: Int): Severity = when {
        score >= maliciousThreshold -> Severity.MALICIOUS
        score >= suspiciousThreshold -> Severity.SUSPICIOUS
        else -> Severity.CLEAN
    }
}
