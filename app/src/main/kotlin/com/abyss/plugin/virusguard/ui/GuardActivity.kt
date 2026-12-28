package com.abyss.plugin.virusguard.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.abyss.plugin.virusguard.guard.GuardRuntime
import com.abyss.plugin.virusguard.appearance.AppearanceClientHub
import com.abyss.plugin.virusguard.appearance.AbyssAppearanceTheme

/**
 * 病毒拦截 · 拦截页（插件自有 UI 入口，manifest `UI_ENTRIES` 指向本类；宿主经 launch intent 打开）。
 *
 * 边到边 + Material 3 主题（动态配色 / 基线方案）；状态持有者为 [GuardController]（Activity 作用域）。
 */
class GuardActivity : ComponentActivity() {

    private var controller: GuardController? = null

    override fun onStart() {
        super.onStart()
        // N-APR-001：每次回前台重查（宿主设置可能已变；ContentObserver 负责停驻实时刷新）。
        AppearanceClientHub.shared.refresh(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        GuardRuntime.init(this)
        val c = GuardController(this)
        controller = c
        // N-APR-001：外观快照刷新（冷启动吃缓存首帧，Provider 结果随后覆盖）。
        AppearanceClientHub.shared.refresh(this)
        setContent {
            AbyssAppearanceTheme(client = AppearanceClientHub.shared) {
                GuardApp(c)
            }
        }
        c.start()
    }

    override fun onStart() {
        super.onStart()
        GuardRuntime.runner.refreshPermission()
    }

    override fun onDestroy() {
        controller?.stop()
        controller = null
        super.onDestroy()
    }
}
