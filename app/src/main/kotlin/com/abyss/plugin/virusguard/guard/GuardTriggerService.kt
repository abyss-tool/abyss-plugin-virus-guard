package com.abyss.plugin.virusguard.guard

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings

/**
 * 触发守护服务（前台服务；自主仓 `feature:guard` 迁入）。
 *
 * 触发通道（锁屏 / 屏幕被病毒遮罩时依然有效 —— 音量键是系统级按键）：
 *  - ContentObserver 监听各音量流的设置值变化 + 广播接收 VOLUME_CHANGED_ACTION
 *    （双通道，120ms 去重）；
 *  - 连击节奏识别：在 triggerWindowMs 内累计 triggerClicks 次音量变化 → 唤出应急面板。
 *
 * 同时是实时防护的前台锚点：安装事件接收器收到事件后在本进程做统一裁决并告警。
 *
 * 自保护（诚实边界）：START_STICKY + onTaskRemoved 回拉 + 前台常驻 + 开机广播重启；
 * 系统级 `am force-stop` 之后 Android 禁止再次自启（免 Root 无解）。
 */
class GuardTriggerService : Service() {

    private val handler = Handler(Looper.getMainLooper())

    /** 最近音量变化时刻（elapsedRealtime）：连击节奏 + 双通道去重。 */
    private val ticks = mutableListOf<Long>()

    private val volumeObserver = object : ContentObserver(handler) {
        override fun onChange(selfChange: Boolean) {
            super.onChange(selfChange)
            onVolumeTick()
        }

        override fun onChange(selfChange: Boolean, uri: Uri?) {
            super.onChange(selfChange, uri)
            onVolumeTick()
        }
    }

    private val volumeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == VOLUME_CHANGED_ACTION) onVolumeTick()
        }
    }

    override fun onCreate() {
        super.onCreate()
        GuardRuntime.init(this)
        startForeground(GuardNotifier.ID_TRIGGER, GuardNotifier.service(this))
        registerVolumeChannels()
        GuardSentinel.arm(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val settings = GuardRuntime.settings
        // 门禁：总开关已关时不得常驻（可能被跨进程守卫或系统误拉），自我停止。
        if (!settings.autoGuard) {
            stopSelf()
            return START_NOT_STICKY
        }
        GuardSentinel.arm(this)
        GuardSentinel.ensureSentinel(this)
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (GuardRuntime.settings.selfProtect) {
            runCatching { startForegroundService(Intent(this, GuardTriggerService::class.java)) }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        runCatching { contentResolver.unregisterContentObserver(volumeObserver) }
        runCatching { unregisterReceiver(volumeReceiver) }
        GuardSentinel.scheduleDelayedRevive(this)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun registerVolumeChannels() {
        runCatching {
            VOLUME_KEYS.forEach { key ->
                contentResolver.registerContentObserver(Settings.System.getUriFor(key), false, volumeObserver)
            }
            registerReceiver(volumeReceiver, IntentFilter(VOLUME_CHANGED_ACTION))
        }
    }

    private fun onVolumeTick() {
        val settings = GuardRuntime.settings
        if (!settings.triggerEnabled) return
        val now = SystemClock.elapsedRealtime()
        val last = ticks.lastOrNull()
        // 双通道去重：同一「按键」两通道命中间隔 < DEDUP_MS，只计一次。
        if (last != null && now - last < DEDUP_MS) return
        val window = settings.triggerWindowMs.toLong()
        ticks.removeAll { now - it > window }
        ticks.add(now)
        if (ticks.size >= settings.triggerClicks) {
            ticks.clear()
            trigger()
        }
    }

    private fun trigger() {
        if (!GuardRuntime.settings.overlayEnabled) return
        runCatching { startForegroundService(Intent(this, GuardOverlayService::class.java)) }
    }

    companion object {
        private val VOLUME_KEYS = listOf(
            "volume_ring", "volume_music", "volume_alarm", "volume_notification", "volume_system", "volume_voice",
        )
        private const val DEDUP_MS = 120L
        private const val VOLUME_CHANGED_ACTION = "android.media.VOLUME_CHANGED_ACTION"

        /** 拉起 / 停止守护服务的统一入口（UI 开关与自愈共用）。 */
        fun start(context: Context) {
            runCatching { context.startForegroundService(Intent(context, GuardTriggerService::class.java)) }
        }

        fun stop(context: Context) {
            runCatching { context.stopService(Intent(context, GuardTriggerService::class.java)) }
        }
    }
}
