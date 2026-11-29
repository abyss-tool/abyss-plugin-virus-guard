package com.abyss.plugin.virusguard

import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.ShieldAnalyzer
import com.abyss.plugin.virusguard.engine.ThreatInput

/**
 * HOST_API v1 宿主入口。
 *
 * 判定内核 = Gen-20 管线（[ShieldAnalyzer]，纯 JVM）：四层十引擎（哈希 / 签名 /
 * 启发式 / 熵值 / 模糊哈希谱系 / 行为 / 模拟引爆 / 网络信誉 / 云情报 / RiskNet-20）
 * → 置信度加权融合 → fail-closed 裁决 → [ProtectionLevel] 档位策略。
 * 安装事件接收器、守护服务与处置面板在管线契约之上接线，管线只换实现不换语义。
 */
class VirusGuardPlugin {

    val id: String = "abyss-plugin-virus-guard"

    val minHostApi: Int = PluginContract.HOST_API_VERSION

    fun describeCapabilities(): List<String> = listOf(
        "Gen-20 判定管线：四层十引擎加权融合 · 置信度裁决 · fail-closed（引擎无输入 / 异常绝不视为放行）",
        "确定性可审计：同一输入同一裁决，每个引擎的分数 / 权重 / 理由 / 引爆轨迹全部落盘",
        "多态谱系归因：spamsum 血统模糊哈希 + token 重合度，改几个字符躲不过家族画像",
        "策略档位（基础 / 标准 / 严格 / 封锁）最高强度为隔离冻结；任何档位都不会静默卸载（N-VIR-006）",
        "云情报默认关闭、只传哈希：令牌桶限流 + 熔断器 + TTL 缓存，云端不可用降级本地判定",
    )

    /** 宿主调用：对一次归一化输入做完整判定。 */
    fun analyze(input: ThreatInput) = ShieldAnalyzer.analyze(input)
}
