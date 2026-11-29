package com.abyss.plugin.virusguard.engine

import kotlin.math.exp
import java.util.Locale

/**
 * RiskNet-20 · 端侧 ML 集成
 * -------------------------
 * 18 维特征 → 逻辑回归 → 风险概率。它是「第二意见」：拿第一层引擎的归一化
 * 分数与原始特征一起看，输出一个独立的风险分进入融合 —— 而不是替代规则。
 *
 * 为什么是逻辑回归而不是大模型：
 *  - 端侧推理 < 2ms，无 GPU、无 native 依赖、纯 JVM 可单测；
 *  - 权重可审计（每个维度一行注释），模型更新 = 一组数字走补丁通道；
 *  - 单调性可测（见 MlEngineTest：输入越危险，输出必然越高 —— 这在 DNN 上
 *    并不天然成立，而安全产品需要这个保证）。
 *
 * 「无输入」维度（引擎适用但 confidence=0）填 0.5 的先验而不是 0：不知道 ≠ 安全；
 * 「不适用」维度（如 APK 目标没有网络信誉引擎）填 0 —— 它对本目标无话可说。
 */
class MlEngine {
    val key = "ml"
    val label = "ML 集成"
    val weight = 0.8

    private val bias = -5.15

    /** 与 [features] 的 18 个维度一一对应。 */
    private val weights = doubleArrayOf(
        2.4,  // 0  hash
        2.0,  // 1  signature
        2.2,  // 2  heuristic
        1.3,  // 3  entropy
        1.6,  // 4  lineage
        1.9,  // 5  behavior
        1.5,  // 6  network
        1.8,  // 7  detonation
        2.3,  // 8  cloud
        0.9,  // 9  权限数量密度
        1.1,  // 10 无障碍
        0.8,  // 11 悬浮窗
        0.7,  // 12 安装来源未知
        1.0,  // 13 签名缺失
        0.9,  // 14 混淆密度
        0.6,  // 15 熵值归一
        1.2,  // 16 URL 目标
        -2.8, // 17 用户白名单
    )

    fun features(input: ThreatInput, others: List<EngineScore>): DoubleArray {
        fun norm(key: String): Double {
            // 不在列表里 = 引擎不适用（如 APK 目标没有网络信誉引擎）→ 0；
            // 在列表里但 confidence=0 = 适用但无输入 / 异常 → 0.5 先验（不知道 ≠ 安全）
            val e = others.firstOrNull { it.key == key } ?: return 0.0
            return if (e.confidence <= 0) 0.5 else e.score / 100.0
        }
        val perms = input.requestedPermissions.map { it.lowerNorm() }
        return doubleArrayOf(
            norm("hash"),
            norm("signature"),
            norm("heuristic"),
            norm("entropy"),
            norm("lineage"),
            norm("behavior"),
            norm("network"),
            norm("detonation"),
            norm("cloud"),
            (perms.size / 25.0).coerceIn(0.0, 1.0),
            if (perms.any { it.endsWith("bind_accessibility_service") }) 1.0 else 0.0,
            if (perms.any { it.endsWith("system_alert_window") }) 1.0 else 0.0,
            if (input.kind == TargetKind.APK && input.installerPackage == null) 1.0 else 0.0,
            if (input.kind == TargetKind.APK && input.signerCertSha256.isEmpty()) 1.0 else 0.0,
            (input.obfuscatorHits / 3.0).coerceIn(0.0, 1.0),
            ((input.maxPayloadEntropy ?: 5.0) / 8.0).coerceIn(0.0, 1.0),
            if (input.kind == TargetKind.URL) 1.0 else 0.0,
            if (input.userWhitelisted) 1.0 else 0.0,
        )
    }

    fun evaluate(input: ThreatInput, others: List<EngineScore>): EngineScore {
        val x = features(input, others)
        val z = bias + weights.indices.sumOf { weights[it] * x[it] }
        val p = 1.0 / (1.0 + exp(-z))
        val confidence = if (others.count { it.confidence > 0 } >= 5) 85 else 60
        return EngineScore(
            key = key,
            label = label,
            score = clampScore(p * 100),
            note = "RiskNet-20 输出 p=" + String.format(Locale.ROOT, "%.3f", p) + "（18 维特征 · 逻辑回归 · 端侧推理）",
            weight = weight,
            confidence = confidence,
        )
    }
}
