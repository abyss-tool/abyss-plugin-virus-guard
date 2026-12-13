package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

import com.abyss.plugin.virusguard.verdict.VerdictEngine

/**
 * 防护档位 —— 用户对「自动化程度」的显式选择。
 * 档位越高，管线自动化的范围越大。默认档语义不变（N-VIR-006 FR-001）：
 * **默认配置下任何 MALICIOUS 判定都不自动卸载**，最高强度 = QUARANTINE
 * （隔离冻结：禁用组件 / 挂起，可恢复），卸载只在处置面板由用户显式触发。
 *
 * 「自动处置档」是用户**显式开启后的非默认配置**（[AutoDisposalContext]）：
 * 开启后 LOCKDOWN 档 + 四条件齐备（白名单未命中 + 决定性证据命中 +
 * 候选唯一 + 快照恢复码已备）时 L2 卸载才可能出现 —— 处置上限对齐竞品
 * 默认态，且每一步都留有可撤回凭据（§4「显式档位」FR）。
 */
@Serializable
enum class ProtectionLevel(val label: String, val desc: String) {
    BASIC("基础", "只提示不干预：恶意与可疑项都交给人工确认，适合测试机"),
    STANDARD("标准", "恶意安装实时阻断；可疑项提示人工确认（推荐）"),
    STRICT("严格", "恶意与高置信可疑一律阻断；新装应用逐一核验"),
    LOCKDOWN("封锁", "恶意项自动隔离冻结（需 Shizuku）；默认绝不自动卸载"),
}

/** 处置动作。BLOCK 仅作用于进行中的安装会话（拦截），不作用于已装应用。 */
enum class DisposalAction { ALLOW, NOTIFY, BLOCK, QUARANTINE, UNINSTALL }

/**
 * 自动处置档上下文（§4「显式档位」—— 四条件门禁的载体）。
 *
 * 全部条件由**执行侧如实注入**，默认值全部为「不满足」（fail-closed）：
 * 任何一项拿不到证据，L2 就不出现 —— 宁可降级为隔离提示，绝不猜。
 */
data class AutoDisposalContext(
    /** 用户是否显式开启自动处置档（默认关闭 = N-VIR-006 默认档语义原样保留）。 */
    val enabled: Boolean = false,
    /**
     * 候选数量（E2）：null = 未知 = **不唯一**；恰好 1 才算候选唯一。
     * 候选 ≥2 一律不自动处置（弹窗列出全部候选与证据）。
     */
    val candidateCount: Int? = null,
    /** 执行侧已留存 APK 快照与恢复码（C5：卸载前必有快照，凭恢复码可撤回）。 */
    val snapshotAvailable: Boolean = false,
) {
    val candidateUnique: Boolean get() = candidateCount == 1

    companion object {
        /** 关闭态（既有 `decide(report, level)` 调用的等价物）。 */
        val DISABLED: AutoDisposalContext = AutoDisposalContext()
    }
}

/**
 * 策略裁决：把判定报告映射为动作。
 *
 * @param legacy 兼容 M1 的 [VerdictEngine.Verdict] 三态（TRUSTED / NOTIFY / REVIEW）——
 *              REVIEW 的人话语义不变：「默认档不静默卸载，处置只由用户显式执行」。
 * @param automatic 是否无需人工介入即执行（true = 拦截 / 隔离 / 自动档卸载）。
 */
data class PolicyDecision(
    val action: DisposalAction,
    val legacy: VerdictEngine.Verdict,
    val reason: String,
    val automatic: Boolean,
)

object PolicyEngine {
    const val STRICT_SUSPICIOUS_CONFIDENCE = 75

    /** 自动卸载四条件的缺项清单（audit / 测试断言用）。 */
    fun missingAutoConditions(
        report: VerdictReport,
        auto: AutoDisposalContext,
    ): List<String> = buildList {
        if (!report.hasDecisiveEvidence) add("决定性证据")
        if (!auto.candidateUnique) add("候选唯一")
        if (!auto.snapshotAvailable) add("快照恢复码")
        if (report.whitelisted) add("白名单未命中")
    }

    fun decide(report: VerdictReport, level: ProtectionLevel): PolicyDecision =
        decide(report, level, AutoDisposalContext.DISABLED)

    /**
     * @param auto 自动处置档上下文（默认 [AutoDisposalContext.DISABLED]：
     *             既有调用点行为不变 —— 默认档不存在任何自动卸载路径）。
     */
    fun decide(report: VerdictReport, level: ProtectionLevel, auto: AutoDisposalContext): PolicyDecision {
        // 白名单硬短路：高于一切规则、档位与自动处置（N-WL-001）
        if (report.whitelisted) {
            return PolicyDecision(DisposalAction.ALLOW, VerdictEngine.Verdict.TRUSTED, "用户白名单放行（信任的用户决策）", false)
        }
        return when (report.verdict) {
            ThreatVerdict.MALICIOUS -> when (level) {
                ProtectionLevel.BASIC -> PolicyDecision(
                    DisposalAction.NOTIFY, VerdictEngine.Verdict.REVIEW,
                    "基础档：恶意样本仅提示，人工确认后处置（不会静默卸载）", false,
                )
                ProtectionLevel.STANDARD, ProtectionLevel.STRICT -> PolicyDecision(
                    DisposalAction.BLOCK, VerdictEngine.Verdict.REVIEW,
                    "恶意样本（置信度 ${report.confidence}%）：阻断进行中的安装会话；已装应用提示人工处置（不会静默卸载）", true,
                )
                ProtectionLevel.LOCKDOWN ->
                    if (auto.enabled && missingAutoConditions(report, auto).isEmpty()) {
                        // §4 L2：显式档位 + 四条件齐备 —— UNINSTALL 才在此出现
                        PolicyDecision(
                            DisposalAction.UNINSTALL, VerdictEngine.Verdict.REVIEW,
                            "封锁档自动处置：决定性证据命中 + 候选唯一 + 快照恢复码已备 —— 执行 L2 卸载（24 小时冷却窗口内凭恢复码可撤回）", true,
                        )
                    } else {
                        PolicyDecision(
                            DisposalAction.QUARANTINE, VerdictEngine.Verdict.REVIEW,
                            if (auto.enabled) {
                                "封锁档：自动卸载条件不齐备（缺 ${missingAutoConditions(report, auto).joinToString("、")}），降级隔离冻结（可恢复）"
                            } else {
                                "封锁档：恶意样本自动隔离冻结（可恢复），默认绝不自动卸载"
                            },
                            true,
                        )
                    }
            }
            ThreatVerdict.SUSPICIOUS -> {
                val highConfidence = report.confidence >= STRICT_SUSPICIOUS_CONFIDENCE
                when {
                    level == ProtectionLevel.BASIC -> PolicyDecision(
                        DisposalAction.NOTIFY, VerdictEngine.Verdict.NOTIFY,
                        "基础档：可疑样本仅提示", false,
                    )
                    level >= ProtectionLevel.STRICT && highConfidence -> PolicyDecision(
                        DisposalAction.BLOCK, VerdictEngine.Verdict.REVIEW,
                        "可疑样本且置信度 ${report.confidence}% ≥ ${STRICT_SUSPICIOUS_CONFIDENCE}%：${level.label}档阻断安装会话，等待人工复核", true,
                    )
                    else -> PolicyDecision(
                        DisposalAction.NOTIFY, VerdictEngine.Verdict.REVIEW,
                        "可疑样本（置信度 ${report.confidence}%）：提示并等待人工确认（不会静默卸载）", false,
                    )
                }
            }
            ThreatVerdict.UNKNOWN -> PolicyDecision(
                DisposalAction.NOTIFY, VerdictEngine.Verdict.REVIEW,
                "无法判定（信号不足或引擎异常）：fail-closed，建议人工核验，绝不静默放行", false,
            )
            ThreatVerdict.CLEAN -> PolicyDecision(
                DisposalAction.ALLOW, VerdictEngine.Verdict.TRUSTED,
                "判定安全（置信度 ${report.confidence}%），放行", false,
            )
        }
    }
}
