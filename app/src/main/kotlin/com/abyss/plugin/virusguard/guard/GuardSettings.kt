package com.abyss.plugin.virusguard.guard

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * 护盾平台设置的持久化（独立 prefs 域 "abyss_guard"，自主仓 `feature:guard` 迁入）。
 *
 * 缺省语义（fail-safe）：应急能力默认**不静默处置**（[defaultAction] = confirm，只弹窗等人
 * 确认）；自动巡检缺省关闭，由用户显式开启。
 *
 * 引擎侧设置（防护档位 / 云情报 / 自动处置档等）仍以 `ShieldRepository` 的 [SettingsState]
 * 为唯一事实源，这里只做镜像读写（[engine]），不另起一份。
 *
 * 快照以 [StateFlow] 扇出：Compose `collectAsState` 即时重组，服务层读同步快照。
 */
class GuardSettings(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _flow = MutableStateFlow(readAll())

    /** 设置快照流（Compose collectAsState 订阅）。 */
    val flow: StateFlow<GuardPrefs> = _flow

    /** 当前同步快照。 */
    fun snapshot(): GuardPrefs = _flow.value

    private fun mutate(block: SharedPreferences.Editor.() -> Unit) {
        prefs.edit().apply(block).apply()
        _flow.value = readAll()
    }

    private fun readAll(): GuardPrefs = GuardPrefs(
        autoGuard = prefs.getBoolean(KEY_AUTO_GUARD, false),
        triggerEnabled = prefs.getBoolean(KEY_TRIGGER, true),
        triggerClicks = prefs.getInt(KEY_CLICKS, DEFAULT_CLICKS).coerceIn(2, 10),
        triggerWindowMs = prefs.getInt(KEY_WINDOW_MS, DEFAULT_WINDOW_MS).coerceIn(1000, 6000),
        overlayEnabled = prefs.getBoolean(KEY_OVERLAY, true),
        defaultAction = prefs.getString(KEY_DEFAULT_ACTION, ACTION_CONFIRM) ?: ACTION_CONFIRM,
        selfProtect = prefs.getBoolean(KEY_SELF_PROTECT, true),
        selfProtectLevel = GuardSelfProtect.normalizeLevel(prefs.getString(KEY_SELF_PROTECT_LEVEL, null)),
        packageWhitelist = prefs.getStringSet(KEY_WHITELIST, emptySet<String>()).orEmpty().toSet(),
        hashWhitelist = prefs.getStringSet(KEY_HASH_WHITELIST, emptySet<String>()).orEmpty().map { it.lowercase() }.toSet(),
        lastScanAt = prefs.getLong(KEY_LAST_SCAN, 0L),
    )

    var autoGuard: Boolean
        get() = snapshot().autoGuard
        set(value) = mutate { putBoolean(KEY_AUTO_GUARD, value) }

    var triggerEnabled: Boolean
        get() = snapshot().triggerEnabled
        set(value) = mutate { putBoolean(KEY_TRIGGER, value) }

    /** 连击次数（默认 5 下）；收敛 2..10。 */
    var triggerClicks: Int
        get() = snapshot().triggerClicks
        set(value) = mutate { putInt(KEY_CLICKS, value.coerceIn(2, 10)) }

    /** 连击时间窗（毫秒）；收敛 1000..6000。 */
    var triggerWindowMs: Int
        get() = snapshot().triggerWindowMs
        set(value) = mutate { putInt(KEY_WINDOW_MS, value.coerceIn(1000, 6000)) }

    var overlayEnabled: Boolean
        get() = snapshot().overlayEnabled
        set(value) = mutate { putBoolean(KEY_OVERLAY, value) }

    /** 触发后的默认动作：[ACTION_CONFIRM] / [ACTION_STOP] / [ACTION_PURGE]。 */
    var defaultAction: String
        get() = snapshot().defaultAction
        set(value) = mutate { putString(KEY_DEFAULT_ACTION, value) }

    var selfProtect: Boolean
        get() = snapshot().selfProtect
        set(value) = mutate { putBoolean(KEY_SELF_PROTECT, value) }

    /** 自保护档位：非法值一律收敛为标准档（fail-safe，绝不静默升档）。 */
    var selfProtectLevel: String
        get() = snapshot().selfProtectLevel
        set(value) = mutate { putString(KEY_SELF_PROTECT_LEVEL, GuardSelfProtect.normalizeLevel(value)) }

    /** 包名白名单（永不处置的应用；防误杀本人可信应用）。 */
    val packageWhitelist: Set<String> get() = snapshot().packageWhitelist

    fun addToWhitelist(pkg: String) {
        if (GuardCommands.isValidPackageName(pkg)) mutate { putStringSet(KEY_WHITELIST, packageWhitelist + pkg) }
    }

    fun removeFromWhitelist(pkg: String) {
        mutate { putStringSet(KEY_WHITELIST, packageWhitelist - pkg) }
    }

    /** 哈希白名单（SHA-256；扫描命中后用户放行的文件）。 */
    val hashWhitelist: Set<String> get() = snapshot().hashWhitelist

    fun addHashToWhitelist(sha256: String) {
        if (sha256.length == 64) mutate { putStringSet(KEY_HASH_WHITELIST, hashWhitelist + sha256.lowercase()) }
    }

    fun removeHashFromWhitelist(sha256: String) {
        mutate { putStringSet(KEY_HASH_WHITELIST, hashWhitelist - sha256.lowercase()) }
    }

    /** 上次全盘扫描时间（0 = 从未）。 */
    var lastScanAt: Long
        get() = snapshot().lastScanAt
        set(value) = mutate { putLong(KEY_LAST_SCAN, value) }

    companion object {
        const val PREFS_NAME = "abyss_guard"
        const val ACTION_CONFIRM = "confirm"
        const val ACTION_STOP = "stop"
        const val ACTION_PURGE = "purge"
        const val DEFAULT_CLICKS = 5
        const val DEFAULT_WINDOW_MS = 2500

        private const val KEY_AUTO_GUARD = "auto_guard"
        private const val KEY_TRIGGER = "trigger_volume"
        private const val KEY_CLICKS = "trigger_clicks"
        private const val KEY_WINDOW_MS = "trigger_window_ms"
        private const val KEY_OVERLAY = "overlay_enabled"
        private const val KEY_DEFAULT_ACTION = "default_action"
        private const val KEY_SELF_PROTECT = "self_protect"
        private const val KEY_SELF_PROTECT_LEVEL = "self_protect_level"
        private const val KEY_WHITELIST = "whitelist"
        private const val KEY_HASH_WHITELIST = "hash_whitelist"
        private const val KEY_LAST_SCAN = "last_scan_at"
    }
}

/** 平台设置快照（不可变；每次写入生成新快照）。 */
data class GuardPrefs(
    val autoGuard: Boolean,
    val triggerEnabled: Boolean,
    val triggerClicks: Int,
    val triggerWindowMs: Int,
    val overlayEnabled: Boolean,
    val defaultAction: String,
    val selfProtect: Boolean,
    val selfProtectLevel: String,
    val packageWhitelist: Set<String>,
    val hashWhitelist: Set<String>,
    val lastScanAt: Long,
) {
    companion object {
        /** 缺省快照（与 prefs 首装缺省一致；UI 首帧占位）。 */
        val DEFAULT = GuardPrefs(
            autoGuard = false, triggerEnabled = true, triggerClicks = 5, triggerWindowMs = 2500,
            overlayEnabled = true, defaultAction = "confirm", selfProtect = true, selfProtectLevel = "standard",
            packageWhitelist = emptySet(), hashWhitelist = emptySet(), lastScanAt = 0L,
        )
    }
}
