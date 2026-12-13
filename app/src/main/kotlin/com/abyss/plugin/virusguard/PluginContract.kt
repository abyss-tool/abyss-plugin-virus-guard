package com.abyss.plugin.virusguard

/**
 * HOST_API v2 契约镜像副本。
 *
 * 唯一事实源 = 主仓 `Abyss-Tools/plugin-sdk/plugin-api/.../PluginContract.kt`；
 * 本副本供独立 APK 插件编译（契约以镜像方式随主仓 spec 演进，变更必须
 * 回主仓修改后同步 —— SDK-001 ABI 纪律：HOST_API_VERSION 只增不减）。
 *
 * v1 → v2 同步（ADR-100 D-5 / ARC-102 §2）：本插件由此获得
 * [ACTION_PLUGIN] 服务动作串与 [META_CAPABILITIES] 能力声明键 ——
 * 「插件 APK 装上去之后宿主绑不到它」的断点正是从这里开始补线。
 * `minHost=1` 插件在 v2 宿主照常加载；本仓 `plugin.json` 已升 `minHost: 2`
 * 并声明 `provides: antivirus-engine-v1`（宿主 v1 fail-closed 拒绝加载）。
 */
object PluginContract {

    /** 宿主插件 API 版本（v1：manifest 发现 + 补丁通道；v2：+ 依赖解析与能力绑定）。 */
    const val HOST_API_VERSION: Int = 2

    /** 插件 manifest 文件名（插件安装目录与插件仓库根的入口文件）。 */
    const val MANIFEST_FILE: String = "plugin.json"

    /** 数据插件安装根目录名（filesDir 之下）。 */
    const val PLUGINS_DIR: String = "plugins"

    /** 插件补丁通道固定读取点（插件仓库 main 分支）。 */
    const val PATCHES_INDEX: String = "patches/index.json"

    /** 插件 id 合法形态：小写字母数字 + 连字符（`abyss-plugin-terminal`）。 */
    val ID_PATTERN: Regex = Regex("^[a-z0-9]+(-[a-z0-9]+)+$")

    /** manifest 中宿主入口声明键（APK 插件 meta-data）。 */
    const val META_HOST_ENTRY: String = "com.abyss.tools.plugin.HOST_ENTRY"

    /** manifest 中 UI 入口声明键（APK 插件自有 Activity）。 */
    const val META_UI_ENTRIES: String = "com.abyss.tools.plugin.UI_ENTRIES"

    // ── HOST_API v2 增量（ADR-100 D-5 / ARC-102 §2）─────────────────────

    /** manifest 中能力声明键（v2 新增：PluginBroker 能力发现的事实源）。 */
    const val META_CAPABILITIES: String = "com.abyss.tools.plugin.CAPABILITIES"

    /** 通用插件服务动作串（AIDL 双向桥：IAbyssPluginHost 挂载点）。 */
    const val ACTION_PLUGIN: String = "com.abyss.tools.plugin.action.PLUGIN"

    /** Linux 运行时服务动作串（abyss-plugin-linux 的 LinuxRuntimeService 发现）。 */
    const val ACTION_LINUX_RUNTIME: String = "com.abyss.tools.plugin.action.LINUX_RUNTIME"

    /** 当前组织内已注册的能力 id（abyss-plugin-linux 提供）。 */
    const val CAPABILITY_LINUX_RUNTIME_V1: String = "linux-runtime-v1"

    /** 能力 id 合法形态：`^[a-z0-9-]+-v[0-9]+$`（主版本变化必须新开 id）。 */
    val CAPABILITY_PATTERN: Regex = Regex("^[a-z0-9-]+-v[0-9]+$")

    /** SessionGrant 有效期上限（ARC-102 FR-005；能力描述可收紧不可放宽）。 */
    const val GRANT_TTL_MAX_SEC: Int = 300
}
