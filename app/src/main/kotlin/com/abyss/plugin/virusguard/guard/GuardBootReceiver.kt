package com.abyss.plugin.virusguard.guard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * 多广播自愈接收器：开机 / 直接启动 / 应用更新后，若「自动检查与拦截」处于开启态，拉起守护
 * 服务并按档位重新登记保活手段。绝不静默常驻（对齐护盾的 fail-safe 缺省）。
 */
class GuardBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action !in ACTIONS) return
        GuardRuntime.init(context)
        if (!GuardRuntime.settings.autoGuard) return
        GuardSentinel.arm(context)
        GuardSentinel.revive(context)
    }

    companion object {
        private val ACTIONS = setOf(
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
        )
    }
}
