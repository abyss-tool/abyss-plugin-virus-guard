package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

import com.abyss.plugin.virusguard.verdict.VerdictEngine

/**
 * 防护档位 —— 用户对「自动化程度」的显式选择。
 * 档位越高，管线自动化的范围越大；但有一条线任何档位都不跨：
 * **绝不自动卸载**（N-VIR-006）。最高强度 = QUARANTINE（隔离冻结：禁用
 * 组件 / 挂起，可恢复），卸载永远只在处置面板由用户显式触发。
 */
@Serializable
enum class ProtectionLevel(val label: String, val desc: String) {
    BASIC("基础", "只提示不干预：恶意与可疑项都交给人工确认，适合测试机"),
    STANDARD("标准", "恶意安装实时阻断；可疑项提示人工确认（推荐）"),
    STRICT("严格", "恶意与高置信可疑一律阻断；新装应用逐一核验"),
    LOCKDOWN("封锁", "恶意项自动隔离冻结（需 Shizuku）；绝不自动卸载"),
}

/** 处置动作。BLOCK 仅作用于进行中的安装会话（拦截），不作用于已装应用。 */
enum class DisposalAction { ALLOW, NOTIFY, BLOCK, QUARANTINE }

/**
 * 策略裁决：把判定报告映射为动作。
 *
 * @param legacy 兼容 M1 的 [VerdictEngine.Verdict] 三态（TRUSTED / NOTIFY / REVIEW）——
 *              REVIEW 的人话语义不变：「不会静默卸载，处置只由用户显式执行」。
 * @param automatic 是否无需人工介入即执行（true = 拦截 / 隔离）。
 */
data class PolicyDecision(
    val action: DisposalAction,
    val legacy: VerdictEngine.Verdict,
    val reason: String,
    val automatic: Boolean,
)

object PolicyEngine {
    const val STRICT_SUSPICIOUS_CONFIDENCE = 75

    fun decide(report: VerdictReport, level: ProtectionLevel): PolicyDecision {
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
                ProtectionLevel.LOCKDOWN -> PolicyDecision(
                    DisposalAction.QUARANTINE, VerdictEngine.Verdict.REVIEW,
                    "封锁档：恶意样本自动隔离冻结（可恢复），绝不自动卸载", true,
                )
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
