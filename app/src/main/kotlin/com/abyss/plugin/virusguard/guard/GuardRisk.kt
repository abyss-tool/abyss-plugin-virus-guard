package com.abyss.plugin.virusguard.guard

/**
 * 本地启发式风险判定（纯 Kotlin，零 Android 依赖 —— 可单测）。自主仓 `feature:guard` 迁入。
 *
 * 定位：这是**锁机 / 恶意软件的应急预警引擎**，只做「高危权限组合 + 锁机行为画像」的
 * 快速信号，**默认只提示、不静默处置**。与 Gen-20 的权限组合引擎互补：Gen-20 看静态
 * 权限组合，本引擎额外接收「是否注册了无障碍服务」「是否处于设备管理器激活态」两个
 * 运行态强信号（应急面板用它在零 IO 下快速给候选应用排序）。
 */
object GuardRisk {

    data class Signal(val label: String, val weight: Int)

    enum class Level { SAFE, LOW, MEDIUM, HIGH }

    data class Assessment(
        val packageName: String,
        val score: Int,
        val level: Level,
        val signals: List<Signal>,
    )

    private const val BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    private const val SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    private const val BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
    private const val RECEIVE_BOOT_COMPLETED = "android.permission.RECEIVE_BOOT_COMPLETED"

    private const val W_ACCESSIBILITY = 8 // 无障碍：可读屏 + 模拟点击（锁机主力）
    private const val W_DEVICE_ADMIN = 6 // 设备管理器：可锁屏 / 改密码 / 清数据
    private const val W_OVERLAY = 5 // 悬浮窗：全屏遮罩盖住系统 UI
    private const val W_INSTALL = 4 // 静默装包：自我扩散 / 装更多毒
    private const val W_BOOT = 2 // 开机自启：重启复活
    private const val W_MANY = 3 // 权限条数过多

    private const val THRESHOLD_MANY = 18
    private const val LEVEL_HIGH = 15
    private const val LEVEL_MEDIUM = 8
    private const val LEVEL_LOW = 3

    private fun levelOf(score: Int): Level = when {
        score >= LEVEL_HIGH -> Level.HIGH
        score >= LEVEL_MEDIUM -> Level.MEDIUM
        score >= LEVEL_LOW -> Level.LOW
        else -> Level.SAFE
    }

    /**
     * 打分。
     * @param requestedPermissions 应用清单里**声明**的权限全集
     * @param hasAccessibilityService 该应用是否注册了无障碍服务
     * @param isDeviceAdmin 该应用是否处于设备管理器激活态
     */
    fun assess(
        packageName: String,
        requestedPermissions: Set<String>,
        hasAccessibilityService: Boolean = false,
        isDeviceAdmin: Boolean = false,
    ): Assessment {
        val signals = mutableListOf<Signal>()

        if (BIND_ACCESSIBILITY in requestedPermissions || hasAccessibilityService) {
            signals += Signal("申请无障碍 / 可模拟点击（锁机主力权限）", W_ACCESSIBILITY)
        }
        if (BIND_DEVICE_ADMIN in requestedPermissions || isDeviceAdmin) {
            signals += Signal("设备管理器（可锁屏 / 改密码 / 清数据）", W_DEVICE_ADMIN)
        }
        if (SYSTEM_ALERT_WINDOW in requestedPermissions) {
            signals += Signal("悬浮窗（可全屏遮罩盖住系统界面）", W_OVERLAY)
        }
        if (REQUEST_INSTALL_PACKAGES in requestedPermissions) {
            signals += Signal("静默安装应用（可自我扩散 / 装更多毒）", W_INSTALL)
        }
        if (RECEIVE_BOOT_COMPLETED in requestedPermissions) {
            signals += Signal("开机自启（重启复活）", W_BOOT)
        }
        if (requestedPermissions.size >= THRESHOLD_MANY) {
            signals += Signal("声明权限过多（${requestedPermissions.size} 项）", W_MANY)
        }

        val score = signals.sumOf { it.weight }
        return Assessment(packageName = packageName, score = score, level = levelOf(score), signals = signals)
    }

    fun levelLabel(level: Level): String = when (level) {
        Level.SAFE -> "安全"
        Level.LOW -> "低危"
        Level.MEDIUM -> "可疑"
        Level.HIGH -> "高危"
    }
}
