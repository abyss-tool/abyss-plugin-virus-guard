package com.abyss.plugin.virusguard.guard

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build

/** 通知渠道与构建器（渠道 id 全仓唯一；Android 8+ 必须先建渠道）。 */
object GuardNotifier {

    const val CHANNEL_SERVICE = "abyss_guard"
    const val CHANNEL_ALERTS = "abyss_guard_alerts"
    const val CHANNEL_OVERLAY = "abyss_guard_overlay"
    const val CHANNEL_SENTINEL = "abyss_guard_sentinel"

    const val ID_TRIGGER = 4201
    const val ID_OVERLAY = 4202
    const val ID_SENTINEL = 4203
    const val ID_ALERT_BASE = 4300

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannels(
            listOf(
                NotificationChannel(CHANNEL_SERVICE, "病毒拦截", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "实时防护前台常驻通知（安装监听 + 锁机自救触发通道）"
                },
                NotificationChannel(CHANNEL_ALERTS, "病毒拦截 · 告警", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "安装事件判定与扫描命中提示"
                },
                NotificationChannel(CHANNEL_OVERLAY, "病毒拦截 · 应急面板", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "应急拦截窗口提示"
                },
                NotificationChannel(CHANNEL_SENTINEL, "病毒拦截 · 守卫", NotificationManager.IMPORTANCE_MIN).apply {
                    description = "跨进程守卫常驻（极限档自保护）"
                },
            ),
        )
    }

    private fun smallIcon(context: Context): Int =
        context.applicationInfo.icon.takeIf { it != 0 } ?: android.R.drawable.ic_menu_manage

    private fun contentIntent(context: Context): PendingIntent? = runCatching {
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName) ?: return@runCatching null
        PendingIntent.getActivity(
            context, 0, launch,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }.getOrNull()

    private fun builder(context: Context, channel: String): Notification.Builder {
        ensureChannels(context)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) Notification.Builder(context, channel)
        else @Suppress("DEPRECATION") Notification.Builder(context)
    }

    /** 前台常驻通知（触发守护服务）。 */
    fun service(context: Context): Notification = builder(context, CHANNEL_SERVICE)
        .setSmallIcon(smallIcon(context))
        .setContentTitle("病毒拦截运行中")
        .setContentText("连击音量键唤出应急面板 · 安装监听待命")
        .setOngoing(true)
        .setContentIntent(contentIntent(context))
        .build()

    /** 前台常驻通知（应急面板服务）。 */
    fun overlay(context: Context): Notification = builder(context, CHANNEL_OVERLAY)
        .setSmallIcon(smallIcon(context))
        .setContentTitle("病毒拦截 · 应急面板")
        .setContentText("选择要处置的应用")
        .setOngoing(true)
        .build()

    /** 前台常驻通知（跨进程守卫）。 */
    fun sentinel(context: Context): Notification = builder(context, CHANNEL_SENTINEL)
        .setSmallIcon(smallIcon(context))
        .setContentTitle("病毒拦截守卫运行中")
        .setContentText("跨进程守护 · 主服务断连即回拉")
        .setOngoing(true)
        .build()

    /**
     * 告警通知（安装事件 / 扫描命中）。@param id 稳定 id（同一包复用，避免刷屏）。
     */
    fun alert(context: Context, id: Int, title: String, text: String, verdict: com.abyss.plugin.virusguard.engine.ThreatVerdict) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        ensureChannels(context)
        val n = builder(context, CHANNEL_ALERTS)
            .setSmallIcon(smallIcon(context))
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .setContentIntent(contentIntent(context))
            .setCategory(if (verdict == com.abyss.plugin.virusguard.engine.ThreatVerdict.MALICIOUS) Notification.CATEGORY_ALARM else Notification.CATEGORY_STATUS)
            .build()
        runCatching { nm.notify(ID_ALERT_BASE + (id % 1000), n) }
    }

}
