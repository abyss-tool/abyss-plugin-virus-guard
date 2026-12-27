package com.abyss.plugin.virusguard.guard

import com.abyss.plugin.virusguard.engine.AutoDisposalContext
import com.abyss.plugin.virusguard.engine.EngineScore
import com.abyss.plugin.virusguard.engine.PolicyDecision
import com.abyss.plugin.virusguard.engine.PolicyEngine
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.Severity
import com.abyss.plugin.virusguard.engine.ShieldAnalyzer
import com.abyss.plugin.virusguard.engine.Signal
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.engine.VerdictReport
import com.abyss.plugin.virusguard.engine.WhitelistSnapshot
import com.abyss.plugin.virusguard.pipeline.ScanSubject
import com.abyss.plugin.virusguard.pipeline.Verdict
import com.abyss.plugin.virusguard.pipeline.VerdictPipeline

/**
 * 统一裁决器（纯 JVM）：Gen-20 十引擎 ∥ 宿主管线 → 取更严结论 → 档位策略。
 *
 * 合并纪律（「不能削弱对抗能力」的落点）：
 *  1. Gen-20 原样运行（`engineCount` 钉 10，既有单测零改动）；
 *  2. 宿主管线（白名单 → 哈希黑名单 → 版本化特征库 → 本地规则 → 云查）并行运行；
 *  3. 任一侧 MALICIOUS → 统一 MALICIOUS，并把宿主侧证据作为**决定性证据**追加进
 *     `engines`（`decisive=true`，与 FusionEngine 的决定性提升同语义：fused 取大、
 *     置信度 ≥ 92），确保「特征库命中即定性」不被低信息引擎稀释；
 *  4. 宿主 SUSPICIOUS 而 Gen-20 未达可疑 → 升为 SUSPICIOUS（宁严勿漏）；
 *  5. 宿主哈希白名单命中 → 视同白名单（与 Gen-20 证书白名单同优先级）；
 *  6. 宿主侧 UNKNOWN 理由（特征库过期 / 云不可达）只追加进理由链，不改变结论。
 */
class UnifiedScanner(
    private val hostPipeline: VerdictPipeline,
    private val gen20: (ThreatInput, WhitelistSnapshot?) -> VerdictReport = { input, wl -> ShieldAnalyzer.analyze(input, wl) },
) {

    /** 一次统一裁决的完整产物。 */
    data class Unified(
        val input: ThreatInput,
        val hostSubject: ScanSubject?,
        val gen20: VerdictReport,
        val host: com.abyss.plugin.virusguard.pipeline.VerdictReport?,
        /** 合并后的最终报告（UI / 审计 / 桥接只认它）。 */
        val report: VerdictReport,
        val decision: PolicyDecision,
        val risk: GuardRisk.Assessment?,
    ) {
        val malicious: Boolean get() = report.verdict == ThreatVerdict.MALICIOUS
        val needsReview: Boolean get() = report.needsReview
    }

    /**
     * @param subject 宿主管线输入；null = 无 APK 摘要（安装广播早期事件），宿主管线跳过。
     * @param auto 自动处置档上下文（默认关闭 = 默认档不存在任何自动卸载路径）。
     */
    fun scan(
        input: ThreatInput,
        subject: ScanSubject?,
        whitelist: WhitelistSnapshot?,
        level: ProtectionLevel,
        auto: AutoDisposalContext = AutoDisposalContext.DISABLED,
        risk: GuardRisk.Assessment? = null,
    ): Unified {
        val gen20Report = gen20(input, whitelist)
        val hostReport = subject?.let { runCatching { hostPipeline.scan(it) }.getOrNull() }
        val merged = merge(gen20Report, hostReport)
        val decision = PolicyEngine.decide(merged, level, auto)
        return Unified(input, subject, gen20Report, hostReport, merged, decision, risk)
    }

    internal fun merge(gen20Report: VerdictReport, hostReport: com.abyss.plugin.virusguard.pipeline.VerdictReport?): VerdictReport {
        if (hostReport == null) return gen20Report

        // ① 宿主哈希白名单命中：视同白名单（高于档位与引擎的一切结论）
        if (hostReport.reasons.any { it.source == "allowlist" }) {
            return gen20Report.copy(
                verdict = ThreatVerdict.CLEAN,
                confidence = 97,
                fusedScore = minOf(gen20Report.fusedScore, 15),
                family = null,
                whitelisted = true,
                signals = listOf(Signal("hash-allowlist", Severity.CLEAN, "用户哈希白名单命中（信任的用户决策高于任何规则）", 1.0)) +
                    gen20Report.signals.filter { it.severity != Severity.MALICIOUS },
            )
        }

        // ⓪ Gen-20 证书白名单已在管线内短路（N-WL-001：高于一切规则、档位与自动处置）——
        //    合并层只追加宿主理由供审计，不让任何威胁源推翻用户的显式信任
        if (gen20Report.whitelisted) {
            return gen20Report.copy(signals = gen20Report.signals + hostReport.reasons.map { r ->
                Signal("host:${r.source}", Severity.CLEAN, "宿主管线（白名单已短路，仅留痕）：${r.message}", 0.0)
            })
        }

        val hostSignals = hostReport.reasons.map { r ->
            Signal(
                source = "host:${r.source}",
                severity = when (r.severity) {
                    Verdict.MALICIOUS -> Severity.MALICIOUS
                    Verdict.SUSPICIOUS -> Severity.SUSPICIOUS
                    Verdict.UNKNOWN -> Severity.UNKNOWN
                    Verdict.CLEAN -> Severity.CLEAN
                },
                message = "宿主管线：${r.message}",
                weight = 1.0,
            )
        }

        return when (hostReport.verdict) {
            Verdict.MALICIOUS -> {
                val top = hostReport.topReason()
                val decisiveEngine = EngineScore(
                    key = HOST_ENGINE_KEY,
                    label = HOST_ENGINE_LABEL,
                    score = 100,
                    note = top?.message ?: "宿主管线命中 MALICIOUS 级证据",
                    weight = 1.0,
                    confidence = 100,
                    family = top?.source?.substringAfter("signature-db:")?.takeIf { top.source.startsWith("signature-db:") },
                    decisive = true,
                )
                gen20Report.copy(
                    verdict = ThreatVerdict.MALICIOUS,
                    confidence = maxOf(gen20Report.confidence, 95),
                    fusedScore = 100,
                    family = gen20Report.family ?: decisiveEngine.family,
                    signals = listOf(Signal("host-decisive", Severity.MALICIOUS, "决定性证据：${decisiveEngine.note}（特征库 / 黑名单命中即定性）", 1.0)) +
                        gen20Report.signals + hostSignals,
                    engines = gen20Report.engines + decisiveEngine,
                )
            }

            Verdict.SUSPICIOUS -> {
                if (gen20Report.verdict == ThreatVerdict.MALICIOUS || gen20Report.verdict == ThreatVerdict.SUSPICIOUS) {
                    gen20Report.copy(signals = gen20Report.signals + hostSignals)
                } else {
                    val softEngine = EngineScore(
                        key = HOST_ENGINE_KEY,
                        label = HOST_ENGINE_LABEL,
                        score = 60,
                        note = hostReport.reasons.filter { it.severity == Verdict.SUSPICIOUS }.joinToString("；") { it.message },
                        weight = 0.9,
                        confidence = 80,
                    )
                    gen20Report.copy(
                        verdict = ThreatVerdict.SUSPICIOUS,
                        confidence = maxOf(gen20Report.confidence, 70).coerceAtMost(90),
                        fusedScore = maxOf(gen20Report.fusedScore, 45),
                        signals = gen20Report.signals + hostSignals,
                        engines = gen20Report.engines + softEngine,
                    )
                }
            }

            Verdict.UNKNOWN, Verdict.CLEAN -> gen20Report.copy(signals = gen20Report.signals + hostSignals)
        }
    }

    companion object {
        const val HOST_ENGINE_KEY = "host-pipeline"
        const val HOST_ENGINE_LABEL = "特征库 / 黑名单管线"
    }
}
