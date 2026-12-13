package com.abyss.plugin.virusguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * HOST_API v2 契约镜像钉扎（SDK-001 / PLG-008）。
 *
 * 镜像副本的唯一事实源在主仓 plugin-sdk；本测试把「镜像漂移」从
 * 运行期提前到 CI 编译期 —— 本仓内任何人改 PluginContract.kt，钉扎
 * 断言即刻红，强制回到主仓改完再同步（与 VerdictEngineTest 同层的
 * 纯 JVM 契约测试）。
 *
 * v2 同步随跨 APK 桥接入落地：插件经 [PluginContract.ACTION_PLUGIN]
 * 被宿主发现绑定，能力声明 [PluginContract.META_CAPABILITIES] 与
 * grant TTL 上限 [PluginContract.GRANT_TTL_MAX_SEC] 全部对齐主仓。
 */
class PluginContractTest {

    @Test
    fun `HOST_API_VERSION 钉扎 v2 - 主仓升版须显式同步本仓`() {
        // SDK-001 ABI 纪律：只增不减。本插件按 v2 契约编译（minHost: 2）；
        // 主仓升 v3 时此处必须显式改钉并评估行为兼容（fail-closed 侧）。
        assertEquals(2, PluginContract.HOST_API_VERSION)
    }

    @Test
    fun `ID_PATTERN 与宿主 PluginIndex 契约一致 - 小写连字符多段`() {
        // 宿主端 plugin.json id / depends.pluginId 同款形态校验
        assertTrue(PluginContract.ID_PATTERN.matches("abyss-plugin-virus-guard"))
        assertTrue(PluginContract.ID_PATTERN.matches("com-example-app"))
        assertFalse(PluginContract.ID_PATTERN.matches("singleword"))
        assertFalse(PluginContract.ID_PATTERN.matches("Upper-Case"))
        assertFalse(PluginContract.ID_PATTERN.matches("trailing-"))
        assertFalse(PluginContract.ID_PATTERN.matches(""))
    }

    @Test
    fun `路径与元数据常量与宿主消费侧字面量一致`() {
        assertEquals("plugin.json", PluginContract.MANIFEST_FILE)
        assertEquals("plugins", PluginContract.PLUGINS_DIR)
        assertEquals("patches/index.json", PluginContract.PATCHES_INDEX)
        assertTrue(PluginContract.META_HOST_ENTRY.startsWith("com.abyss.tools.plugin."))
        assertTrue(PluginContract.META_UI_ENTRIES.startsWith("com.abyss.tools.plugin."))
    }

    @Test
    fun `v2 增量 - 服务动作串与能力声明键与主仓字面量一致`() {
        // 桥服务 intent-filter 与宿主 PluginBroker 的发现串必须是同一字面量
        assertEquals("com.abyss.tools.plugin.action.PLUGIN", PluginContract.ACTION_PLUGIN)
        assertEquals("com.abyss.tools.plugin.action.LINUX_RUNTIME", PluginContract.ACTION_LINUX_RUNTIME)
        assertEquals("com.abyss.tools.plugin.CAPABILITIES", PluginContract.META_CAPABILITIES)
    }

    @Test
    fun `v2 增量 - 能力 id 形态与已注册能力`() {
        assertEquals("linux-runtime-v1", PluginContract.CAPABILITY_LINUX_RUNTIME_V1)
        // 本插件能力 id（antivirus-engine-v1）必须过宿主同款形态校验
        assertTrue(PluginContract.CAPABILITY_PATTERN.matches("antivirus-engine-v1"))
        assertTrue(PluginContract.CAPABILITY_PATTERN.matches("linux-runtime-v1"))
        assertFalse(PluginContract.CAPABILITY_PATTERN.matches("antivirus-engine"))
        assertFalse(PluginContract.CAPABILITY_PATTERN.matches("antivirus-engine-V1"))
        assertFalse(PluginContract.CAPABILITY_PATTERN.matches("Antivirus-Engine-v1"))
    }

    @Test
    fun `v2 增量 - SessionGrant TTL 上限 300s`() {
        // ARC-102 FR-005：能力描述可收紧不可放宽；GrantVerifier 按此上限拒绝长 TTL
        assertEquals(300, PluginContract.GRANT_TTL_MAX_SEC)
    }
}
