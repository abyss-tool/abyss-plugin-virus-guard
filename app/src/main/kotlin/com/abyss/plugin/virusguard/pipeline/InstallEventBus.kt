package com.abyss.plugin.virusguard.pipeline

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 安装监听模式（N-VIR-001 FR-001/FR-002/FR-003）。
 *
 *  - SHIZUKU_SESSION：Shizuku 可用时挂接 pm install-session 监听，可主动拦截；
 *  - BROADCAST_ONLY：无 Shizuku 时降级为 PACKAGE_ADDED 广播监听，**仅提示**不拦截；
 *  - POLLING_DUMPSYS：ROM 不发广播 / 会话回调时，dumpsys package 轮询降级（兜底）；
 *  - DISABLED：用户未授权或服务未启动。
 */
enum class InstallMonitorMode {
    SHIZUKU_SESSION,
    BROADCAST_ONLY,
    POLLING_DUMPSYS,
    DISABLED,
}

/** 安装事件（被管线消费的最小数据单元）。 */
data class InstallEvent(
    val packageName: String,
    val installerPackageName: String? = null,
    val sessionId: Int? = null,
    val apkPath: String? = null,
    val sha256: String? = null,
    val signerSha256: String? = null,
    val fileSizeBytes: Long = 0L,
    val mode: InstallMonitorMode,
    val receivedAtMs: Long = System.currentTimeMillis(),
)

/** 安装事件监听器（Android 侧 Receiver / 会话观察者经 [InstallEventBus.dispatch] 接入）。 */
fun interface InstallEventListener {
    fun onInstallEvent(event: InstallEvent)
}

/**
 * 安装事件总线（N-VIR-001）。
 *
 *  - 集中注册 / 分发安装事件（线程安全）；
 *  - 记录当前运行模式 [currentMode]，供 UI 展示 "当前监听能力"；
 *  - [ensureRegistered] 多次调用不重复注册监听、不产生重复事件；模式每次如实更新
 *    （Shizuku 断链时 Android 层降级调 ensureRegistered(BROADCAST_ONLY)，UI 必须可见）。
 */
object InstallEventBus {
    @Volatile private var currentMode: InstallMonitorMode = InstallMonitorMode.DISABLED
    private val listeners = CopyOnWriteArrayList<InstallEventListener>()
    private val registered = AtomicBoolean(false)

    /** 监听器异常回调（Android 侧接审计；默认静默）。 */
    @Volatile
    var onListenerFailure: ((Throwable) -> Unit)? = null

    fun currentMode(): InstallMonitorMode = currentMode

    fun register(listener: InstallEventListener) {
        listeners.add(listener)
    }

    fun unregister(listener: InstallEventListener) {
        listeners.remove(listener)
    }

    /** @return true 表示本次为首次注册；false 表示此前已注册（监听幂等跳过）。 */
    fun ensureRegistered(mode: InstallMonitorMode): Boolean {
        currentMode = mode
        return registered.compareAndSet(false, true)
    }

    /** 开机恢复 / 服务重启时调用，状态重置为 DISABLED 再 re-register。 */
    fun resetForBoot() {
        registered.set(false)
        currentMode = InstallMonitorMode.DISABLED
    }

    /** 分发安装事件给所有监听器（单个监听器异常不影响其它监听器）。 */
    fun dispatch(event: InstallEvent) {
        for (l in listeners) {
            runCatching { l.onInstallEvent(event) }
                .onFailure { t -> onListenerFailure?.invoke(t) }
        }
    }

    /** 监听器数量（单测 / 诊断用）。 */
    fun listenerCount(): Int = listeners.size
}
