package com.abyss.plugin.virusguard.guard

import android.app.AlarmManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.SystemClock

/**
 * 自保护调度门面（Android 侧）：按档位登记 / 撤销「周期自愈任务 + 闹钟兜底」，并统一拉起
 * 守护服务。纯决策在 [GuardSelfProtect]（可单测），此处只做系统 API 编排与防抖。
 *
 * fail-safe：所有系统调用 runCatching 包裹 —— 个别 ROM 拒绝 JobScheduler / 周期闹钟时，
 * 降级为「少一层自愈」而非崩溃；能力缺失不谎报为已具备。
 */
object GuardSentinel {

    /** 自保护是否处于生效态（总开关 + 自保护开关同时开启）。 */
    fun isEnabled(context: Context): Boolean {
        GuardRuntime.init(context)
        val s = GuardRuntime.settings
        return s.autoGuard && s.selfProtect
    }

    /** 按当前档位登记保活手段（幂等）：极限档登记 Job + 闹钟；标准档 / 关闭态撤销登记。 */
    fun arm(context: Context) {
        GuardRuntime.init(context)
        val s = GuardRuntime.settings
        val on = s.autoGuard && s.selfProtect
        val plan = GuardSelfProtect.planFor(s.selfProtectLevel)
        if (on && plan.usePeriodicJob) scheduleJob(context) else cancelJob(context)
        if (on && plan.useAlarmFallback) scheduleAlarm(context) else cancelAlarm(context)
    }

    /** 撤销全部保活登记（关闭自保护 / 关闭总开关时）。 */
    fun disarm(context: Context) {
        cancelJob(context)
        cancelAlarm(context)
    }

    /** 立即（防抖后）拉起守护服务；极限档同时确保跨进程守卫在线。 */
    fun revive(context: Context) {
        if (!isEnabled(context)) return
        val now = SystemClock.elapsedRealtime()
        if (!GuardSelfProtect.shouldRevive(now, lastReviveAt)) return
        lastReviveAt = now
        GuardTriggerService.start(context)
        ensureSentinel(context)
    }

    /** 仅确保跨进程守卫在线（不回拉守护服务本身）—— 供守护服务自身上下文调用。 */
    fun ensureSentinel(context: Context) {
        val s = GuardRuntime.settings
        if (!s.autoGuard || !s.selfProtect) return
        if (!GuardSelfProtect.planFor(s.selfProtectLevel).useCrossProcessGuard) return
        runCatching { context.startForegroundService(Intent(context, GuardSentinelService::class.java)) }
    }

    /** 守护服务销毁后延迟回拉：登记一次性闹钟（避免在 onDestroy 里直接重启被系统节流）。 */
    fun scheduleDelayedRevive(context: Context) {
        if (!isEnabled(context)) return
        runCatching {
            val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + GuardSelfProtect.REVIVE_DELAY_MS, oncePendingIntent(context))
        }
    }

    private fun scheduleJob(context: Context) {
        runCatching {
            val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as JobScheduler
            js.schedule(
                JobInfo.Builder(GuardSelfProtect.JOB_ID, ComponentName(context, GuardSentinelJob::class.java))
                    .setPersisted(true) // 跨重启保留（依赖 RECEIVE_BOOT_COMPLETED 权限）
                    .setPeriodic(GuardSelfProtect.JOB_INTERVAL_MS)
                    .build(),
            )
        }
    }

    private fun cancelJob(context: Context) {
        runCatching {
            val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as JobScheduler
            js.cancel(GuardSelfProtect.JOB_ID)
        }
    }

    private fun scheduleAlarm(context: Context) {
        runCatching {
            val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            am.setInexactRepeating(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + GuardSelfProtect.ALARM_INTERVAL_MS,
                GuardSelfProtect.ALARM_INTERVAL_MS,
                repeatingPendingIntent(context),
            )
        }
    }

    private fun cancelAlarm(context: Context) {
        runCatching {
            val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            am.cancel(repeatingPendingIntent(context))
        }
    }

    private fun repeatingPendingIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context, REQUEST_REPEATING, reviveIntent(context),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun oncePendingIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context, REQUEST_ONCE, reviveIntent(context),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun reviveIntent(context: Context): Intent =
        Intent(context, GuardReviveReceiver::class.java).setAction(GuardReviveReceiver.ACTION_REVIVE)

    /** 最近一次自愈时刻（进程内防抖）。 */
    @Volatile
    private var lastReviveAt = 0L

    private const val REQUEST_REPEATING = 0x4112
    private const val REQUEST_ONCE = 0x4113
}
