package com.abyss.plugin.virusguard.guard

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder

/**
 * 跨进程守卫服务（独立进程 `:shield`）—— 极限档自保护组件。
 *
 * 与主进程的 [GuardTriggerService] 互为耳目：本服务以 bindService 常连接主服务，一旦主服务
 * 断连（被单进程强杀 / 被清理工具扫掉），立即把主服务拉起。诚实边界：系统级 `am force-stop`
 * 会杀掉本应用全部进程，此后禁止自启 —— 跨进程守卫抵抗的是「单进程强杀 / 杀最近任务」。
 */
class GuardSentinelService : Service() {

    private var mainBound = false

    private val mainConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            mainBound = true
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            mainBound = false
            // 仅在自保护仍生效时回拉 —— 用户已关闭自保护则不再拉起（防拉锯）。
            if (!GuardSentinel.isEnabled(this@GuardSentinelService)) return
            runCatching { startForegroundService(Intent(this@GuardSentinelService, GuardTriggerService::class.java)) }
        }
    }

    override fun onCreate() {
        super.onCreate()
        startForeground(GuardNotifier.ID_SENTINEL, GuardNotifier.sentinel(this))
        bindMain()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!GuardSentinel.isEnabled(this)) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (!mainBound) bindMain()
        return START_STICKY
    }

    override fun onDestroy() {
        runCatching { unbindService(mainConnection) }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun bindMain() {
        runCatching {
            bindService(Intent(this, GuardTriggerService::class.java), mainConnection, Context.BIND_AUTO_CREATE)
        }
    }
}
