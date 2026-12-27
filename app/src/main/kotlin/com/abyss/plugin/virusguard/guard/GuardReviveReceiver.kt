package com.abyss.plugin.virusguard.guard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** 闹钟兜底自愈接收器（AlarmManager 到期回调）—— 只做转发，防抖由 [GuardSentinel.revive] 裁决。 */
class GuardReviveReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_REVIVE) return
        GuardRuntime.init(context)
        GuardSentinel.revive(context)
    }

    companion object {
        const val ACTION_REVIVE = "com.abyss.plugin.virusguard.action.REVIVE"
    }
}
