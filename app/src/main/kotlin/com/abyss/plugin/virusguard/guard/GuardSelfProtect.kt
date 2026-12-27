package com.abyss.plugin.virusguard.guard

/**
 * 自保护档位决策（纯 Kotlin，零 Android 依赖 —— 可单测）。自主仓 `feature:guard` 迁入。
 *
 *  - 标准档：前台常驻 + START_STICKY + 任务移除回拉 + 开机自愈（基础层）；
 *  - 极限档：叠加 周期自愈任务 + 闹钟兜底 + 多广播自愈 + 跨进程守卫。
 *
 * 诚实边界：以上手段可对抗普通后台清理、单进程强杀、重启；但系统级 `am force-stop`
 * 之后 Android 禁止自启 —— 不宣称「绝对杀不死」。
 */
object GuardSelfProtect {

    const val LEVEL_STANDARD = "standard"
    const val LEVEL_MAXIMUM = "maximum"

    /** 周期自愈任务周期（JobScheduler 平台下限 15 分钟）。 */
    const val JOB_INTERVAL_MS = 15 * 60 * 1000L
    const val ALARM_INTERVAL_MS = 20 * 60 * 1000L
    const val MIN_REVIVE_GAP_MS = 1_500L
    const val REVIVE_DELAY_MS = 1_500L
    const val JOB_ID = 0x4111

    data class RevivePlan(
        val usePeriodicJob: Boolean,
        val useAlarmFallback: Boolean,
        val useMultiBroadcast: Boolean,
        val useCrossProcessGuard: Boolean,
    )

    /** 档位 → 保活手段。未知档位一律退化为标准档（fail-safe，绝不静默升档）。 */
    fun planFor(level: String): RevivePlan = when (level) {
        LEVEL_MAXIMUM -> RevivePlan(true, true, true, true)
        else -> RevivePlan(false, false, false, false)
    }

    fun normalizeLevel(level: String?): String =
        if (level == LEVEL_MAXIMUM) LEVEL_MAXIMUM else LEVEL_STANDARD

    /** 防抖：距上次自愈已达最小间隔才允许再次拉起。 */
    fun shouldRevive(nowMs: Long, lastReviveMs: Long, minGapMs: Long = MIN_REVIVE_GAP_MS): Boolean =
        nowMs - lastReviveMs >= minGapMs

    fun levelLabel(level: String): String = when (level) {
        LEVEL_MAXIMUM -> "极限"
        else -> "标准"
    }
}
