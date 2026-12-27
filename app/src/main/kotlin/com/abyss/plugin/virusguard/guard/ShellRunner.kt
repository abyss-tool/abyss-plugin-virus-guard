package com.abyss.plugin.virusguard.guard

import android.content.pm.PackageManager
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import moe.shizuku.server.IRemoteProcess
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku
import java.util.concurrent.atomic.AtomicBoolean

/** 指令执行结果（与主壳 core:shell 的 ShellResult 同语义）。 */
data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false,
) {
    /** 超时 ≠ 成功（fail-closed 纪律）。 */
    val isSuccess: Boolean get() = exitCode == 0 && !timedOut
}

/** 指令通道抽象：UI / 服务只认这一个入口；单测注入桩实现。 */
interface ShellRunner {
    /** 是否处于「可用」态（已运行且已授权）。不可用时 exec 恒失败并给人话原因。 */
    fun isReady(): Boolean

    /** 执行一条 shell 指令（adb shell 上下文）。不抛异常，失败以 Result.failure 返回。 */
    suspend fun exec(command: String, timeoutMs: Long = DEFAULT_TIMEOUT_MS): Result<ShellResult>

    companion object {
        const val DEFAULT_TIMEOUT_MS = 20_000L
    }
}

/** Shizuku 通道不可用（未运行 / 未授权）—— 人话异常。 */
class ShellUnavailableException(message: String) : Exception(message)

/**
 * Shizuku 运行态（与主壳 ShizukuStatus 同语义的精简版）。
 * NotRunning 同时覆盖「未安装」与「未启动」—— 对用户而言动作一致（去启动 Shizuku）。
 */
sealed interface ShizukuState {
    val ready: Boolean

    data object NotRunning : ShizukuState {
        override val ready: Boolean get() = false
    }

    data class Running(val authorized: Boolean) : ShizukuState {
        override val ready: Boolean get() = authorized
    }
}

/**
 * Shizuku 指令通道（独立授权：本插件是独立 APK，按 Shizuku per-app 授权机制需单独授权一次）。
 *
 * 通道：Shizuku binder → IShizukuService.newProcess（Shizuku 官方 AIDL，uid 2000 shell 上下文）。
 * 纪律（与主壳 ShizukuShellGateway 同款）：每次执行前 pingBinder + checkSelfPermission；
 * 超时看门狗强杀；流读取有界。
 */
class ShizukuShellRunner : ShellRunner {

    private val listeners = Shizuku.addRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode == REQUEST_CODE) {
            permissionGranted.set(grantResult == PackageManager.PERMISSION_GRANTED)
        }
    }

    private val binderReceived = AtomicBoolean(false)
    private val permissionGranted = AtomicBoolean(false)

    private val binderListener = Shizuku.OnBinderReceivedListener { binderReceived.set(true) }
    private val binderDeadListener = Shizuku.OnBinderDeadListener { binderReceived.set(false) }

    init {
        runCatching { Shizuku.addBinderReceivedListenerSticky(binderListener) }
        runCatching { Shizuku.addBinderDeadListener(binderDeadListener) }
        refreshPermission()
    }

    /** 当前运行态快照。 */
    fun state(): ShizukuState {
        val alive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
        if (!alive) return ShizukuState.NotRunning
        refreshPermission()
        return ShizukuState.Running(authorized = permissionGranted.get())
    }

    /** 发起独立授权请求（用户在 Shizuku 的授权管理里允许）。 */
    fun requestPermission() {
        runCatching { Shizuku.requestPermission(REQUEST_CODE) }
    }

    override fun isReady(): Boolean = state().ready

    override suspend fun exec(command: String, timeoutMs: Long): Result<ShellResult> =
        withContext(Dispatchers.IO) {
            runCatching {
                when (val s = state()) {
                    ShizukuState.NotRunning ->
                        throw ShellUnavailableException("Shizuku 未运行 —— 请先启动 Shizuku（无线调试或连接电脑激活），再回来重试")
                    is ShizukuState.Running -> if (!s.authorized) {
                        throw ShellUnavailableException("Shizuku 已运行但未授权病毒拦截 —— 请在 Shizuku 的「授权管理」中允许本插件")
                    }
                }
                val binder = Shizuku.getBinder()
                    ?: throw ShellUnavailableException("Shizuku binder 不可用（服务刚断开，稍后重试）")
                val service = IShizukuService.Stub.asInterface(binder)
                val process: IRemoteProcess = service.newProcess(arrayOf("sh", "-c", command), null, null)
                try {
                    runWithWatchdog(process, timeoutMs)
                } finally {
                    runCatching { process.destroy() }
                }
            }
        }

    /** 并发读双流 + 看门狗超时。 */
    private fun runWithWatchdog(process: IRemoteProcess, timeoutMs: Long): ShellResult {
        val watchdogFired = AtomicBoolean(false)
        val watchdog = Thread({
            try {
                Thread.sleep(timeoutMs)
                watchdogFired.set(true)
                runCatching { process.destroy() }
            } catch (_: InterruptedException) {
                // 正常完成被打断：不杀
            }
        }, "vg-sh-watchdog").apply { isDaemon = true; start() }

        val out = StringBuilder()
        val err = StringBuilder()
        // IRemoteProcess 的流是 ParcelFileDescriptor（Shizuku AIDL），包成 InputStream 再读
        val outThread = readStream(ParcelFileDescriptor.AutoCloseInputStream(process.inputStream), out, "vg-sh-stdout")
        val errThread = readStream(ParcelFileDescriptor.AutoCloseInputStream(process.errorStream), err, "vg-sh-stderr")

        val exitCode: Int
        try {
            exitCode = process.waitFor()
        } finally {
            watchdog.interrupt()
        }
        runCatching { outThread.join(2_000) }
        runCatching { errThread.join(2_000) }
        return ShellResult(
            exitCode = exitCode,
            stdout = out.toString(),
            stderr = err.toString(),
            timedOut = watchdogFired.get(),
        )
    }

    private fun readStream(stream: java.io.InputStream, sink: StringBuilder, name: String): Thread =
        Thread({
            runCatching {
                stream.bufferedReader().forEachLine { line ->
                    if (sink.length < MAX_STREAM) {
                        synchronized(sink) { sink.append(line).append('\n') }
                    }
                }
            }
        }, name).apply { isDaemon = true; start() }

    /** 重新读取授权结果（页面 onStart 时刷新 Shizuku 状态）。 */
    fun refreshPermission() {
        val granted = runCatching { Shizuku.checkSelfPermission() }.getOrDefault(-1) == PackageManager.PERMISSION_GRANTED
        permissionGranted.set(granted)
    }

    companion object {
        private const val REQUEST_CODE = 0x5A01
        private const val MAX_STREAM = 256 * 1024
    }
}
