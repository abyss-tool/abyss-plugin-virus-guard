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
        "策略档位（基础 / 标准 / 严格 / 封锁）默认最高为隔离冻结；显式开启「自动处置档」后，决定性证据 + 候选唯一 + 快照恢复码四条件齐备才允许 L2 卸载，且卸载前必留 APK 快照与恢复码（默认配置绝不静默卸载，N-VIR-006）",
        "跨 APK AIDL 双向桥（HOST_API v2，antivirus-engine-v1）：安装事件归一判定 + 宿主签发 SessionGrant（nonce 一次性 / TTL ≤ 300s）+ 调用方签名 pin + 宿主死亡即时回收",
        "病毒白名单单一事实源：签名证书主键 + 快照硬短路（高于档位 / 置信度 / 云查的一切结论）",
        "云情报默认关闭、只传哈希：令牌桶限流 + 熔断器 + TTL 缓存，云端不可用降级本地判定",
        "统一裁决（v0.2.0）：Gen-20 十引擎 ∥ 宿主管线（版本化特征库 + 持久化哈希黑名单 + 本地规则 + VirusTotal 云查）并联，任一侧 MALICIOUS 即定性（决定性证据不被稀释）",
        "APK 采集层：SHA-256 / 签名证书 / 权限清单 / DEX·原生库·熵值·内嵌 URL 静态特征 + 运行态信号（无障碍已启用 / 设备管理器已激活 / 隐藏图标）",
        "锁机自救：连击音量键唤出 Material 3 应急面板（TYPE_APPLICATION_OVERLAY，覆盖在病毒界面之上）+ 自保护哨兵（标准 / 极限档）",
        "Shizuku 独立授权处置：强制停止 / 停用 / 卸载 / 清数据经 adb shell 上下文；未授权时只提示，绝不谎报处置",
        "Material 3 界面：拦截页（动态配色 / M3 基线主题 · 导航栏 · 卡片 · 分段按钮 · 底部弹层）与应急悬浮窗同一主题",
    )

    /** 宿主调用：对一次归一化输入做完整判定。 */
    fun analyze(input: ThreatInput) = ShieldAnalyzer.analyze(input)
}
