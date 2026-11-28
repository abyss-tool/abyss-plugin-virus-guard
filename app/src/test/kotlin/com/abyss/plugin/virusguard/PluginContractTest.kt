package com.abyss.plugin.virusguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * HOST_API v1 契约镜像钉扎（SDK-001）。
 *
 * 镜像副本的唯一事实源在主仓 plugin-sdk；本测试把「镜像漂移」从
 * 运行期提前到 CI 编译期 —— 本仓内任何人改 PluginContract.kt，钉扎
 * 断言即刻红，强制回到主仓改完再同步（与 VerdictEngineTest 同层的
 * 纯 JVM 契约测试）。
 */
class PluginContractTest {

    @Test
    fun `HOST_API_VERSION 钉扎 v1 - 主仓升版须显式同步本仓`() {
        // SDK-001 ABI 纪律：只增不减。本插件按 v1 契约编译；主仓升 v2
        // 时此处必须显式改钉并评估行为兼容（fail-closed 侧）。
        assertEquals(1, PluginContract.HOST_API_VERSION)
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
}
