package com.abyss.plugin.virusguard.bridge

/**
 * 本插件对外提供的唯一注册能力 id（与主仓 `PluginContract` 的注册表演进对齐；
 * 主仓登记 `CAPABILITY_ANTIVIRUS_ENGINE_V1` 后随契约镜像同步收编）。
 * 能力 id 形态受 [com.abyss.plugin.virusguard.PluginContract.CAPABILITY_PATTERN] 约束：
 * `^[a-z0-9-]+-v[0-9]+$`，主版本变化必须新开 id。
 */
object VirusGuardContract {
    const val CAPABILITY_ANTIVIRUS_ENGINE_V1: String = "antivirus-engine-v1"
}
