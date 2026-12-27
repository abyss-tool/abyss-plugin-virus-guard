package com.abyss.plugin.virusguard.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.abyss.plugin.virusguard.guard.GuardRuntime
import com.abyss.plugin.virusguard.ui.theme.VirusGuardTheme

/**
 * 病毒拦截 · 拦截页（插件自有 UI 入口，manifest `UI_ENTRIES` 指向本类；宿主经 launch intent 打开）。
 *
 * 边到边 + Material 3 主题（动态配色 / 基线方案）；状态持有者为 [GuardController]（Activity 作用域）。
 */
class GuardActivity : ComponentActivity() {

    private var controller: GuardController? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        GuardRuntime.init(this)
        val c = GuardController(this)
        controller = c
        setContent {
            VirusGuardTheme {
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
