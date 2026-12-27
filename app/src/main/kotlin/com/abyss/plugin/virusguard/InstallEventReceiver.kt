package com.abyss.plugin.virusguard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventSource
import com.abyss.plugin.virusguard.engine.DisposalAction
import com.abyss.plugin.virusguard.engine.PolicyEngine
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.guard.GuardNotifier
import com.abyss.plugin.virusguard.guard.GuardRuntime
import com.abyss.plugin.virusguard.guard.GuardTriggerService
import com.abyss.plugin.virusguard.pipeline.InstallEvent
import com.abyss.plugin.virusguard.pipeline.InstallEventBus
import com.abyss.plugin.virusguard.pipeline.InstallMonitorMode
import com.abyss.plugin.virusguard.verdict.AuditLog
import com.abyss.plugin.virusguard.verdict.VerdictEngine
import java.io.File

/**
 * 安装事件接收器（N-VIR-001 / E1 广播级）。
 *
 * `PACKAGE_ADDED` / `PACKAGE_REPLACED`（exported=false —— 保护广播仅系统可发，恶意 App 无法
 * 伪造事件喂给判定管线）：
 *  1. 归一化 → [InstallEventBus] 分发（宿主管线兼容层）；
 *  2. 采集 APK 事实（哈希 / 签名 / 权限 / 运行态信号）→ **统一裁决**（Gen-20 ∥ 宿主管线）；
 *  3. 事件落盘 + 审计 + 告警通知。
 *
 * **广播在安装完成后到达，只能提示不能回拦** —— automatic 决策一律降为 NOTIFY 等人工动作，
 * 绝不谎报「已拦截 / 已隔离」（真实拦截随 Shizuku 会话级监听接入：[InstallMonitorMode.SHIZUKU_SESSION]）。
 *
 * `BOOT_COMPLETED`：冷启动补扫 —— 只复扫此前 BLOCKED / PENDING 的目标（C6 反重装复判的复扫半边）。
 * `MY_PACKAGE_REPLACED`：自更新后宿主重新绑定，无需动作（audit 留痕）。
 */
class InstallEventReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED, Intent.ACTION_PACKAGE_REPLACED -> handleInstall(context, intent)
            Intent.ACTION_BOOT_COMPLETED -> onBoot(context)
            Intent.ACTION_MY_PACKAGE_REPLACED -> noteLifecycle(context, "self-updated")
            else -> return
        }
    }

    private fun handleInstall(context: Context, intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        if (pkg == context.packageName) return
        GuardRuntime.init(context)
        // APK 哈希 + 静态读取是重 IO：goAsync 把接收器生命周期延到后台线程算完再结束
        val pending = goAsync()
        Thread({
            // 接收器绝不崩溃：任何异常（存储损坏 / 引擎异常）都收敛为审计留痕
            runCatching {
            val rt = GuardRuntime
            val installer = intent.getStringExtra(Intent.EXTRA_INSTALLER_PACKAGE_NAME)
            InstallEventBus.dispatch(InstallEvent(packageName = pkg, installerPackageName = installer, mode = InstallEventBus.currentMode()))

            val settings = rt.repository.settingsState()
            if (!settings.scanOnInstall) return@runCatching

            // 安装广播路径：先做统一裁决；广播不能回拦，automatic 决策降为 NOTIFY
            val unified = rt.scanPackage(pkg, installer, deep = true) ?: return@runCatching
            val decision = PolicyEngine.decide(unified.report, settings.protectionLevel)
            val postInstall = if (decision.automatic) {
                decision.copy(action = DisposalAction.NOTIFY, reason = "安装广播路径仅提示（不能回拦已完成的安装）；${decision.reason}")
            } else {
                decision
            }
            rt.repository.recordVerdict(unified.report, postInstall, EventSource.INSTALL)
            if (settings.notify && unified.report.verdict != ThreatVerdict.CLEAN) {
                GuardNotifier.alert(
                    context,
                    id = pkg.hashCode(),
                    title = when (unified.report.verdict) {
                        ThreatVerdict.MALICIOUS -> "发现恶意应用 · ${unified.report.family ?: "未归因"}"
                        ThreatVerdict.SUSPICIOUS -> "发现可疑应用"
                        else -> "新装应用待人工核验"
                    },
                    text = "$pkg（置信度 ${unified.report.confidence}%）：${postInstall.reason}",
                    verdict = unified.report.verdict,
                )
            }
                AuditLog(File(context.filesDir, "audit.log"))
                    .append(VerdictEngine.evaluate(VerdictEngine.InstallEvent(packageName = pkg)), pkg, matchedRule = null)
            }.onFailure { noteLifecycle(context, "install-event-failed:${it::class.java.simpleName}") }
            runCatching { pending.finish() }
        }, "vg-install-event").start()
    }

    /** 冷启动补扫：只复扫此前被标记的目标（C6 反重装复判）；同时按设置拉起守护服务。 */
    private fun onBoot(context: Context) {
        runCatching {
            GuardRuntime.init(context)
            InstallEventBus.resetForBoot()
            val rt = GuardRuntime
            if (rt.settings.autoGuard) GuardTriggerService.start(context)
            val flagged = rt.repository.events(500)
                .filter { it.action == EventAction.BLOCKED || it.action == EventAction.PENDING }
                .map { it.target }
                .distinct()
                .filter { it != context.packageName && isInstalled(context, it) }
            flagged.forEach { pkg ->
                val unified = rt.scanPackage(pkg) ?: return@forEach
                rt.repository.recordVerdict(unified.report, PolicyEngine.decide(unified.report, rt.repository.settingsState().protectionLevel), EventSource.SCAN)
            }
        }.onFailure { noteLifecycle(context, "boot-rescan-failed:${it::class.java.simpleName}") }
    }

    private fun isInstalled(context: Context, pkg: String): Boolean =
        runCatching { context.packageManager.getPackageInfo(pkg, 0) != null }.getOrDefault(false)

    private fun noteLifecycle(context: Context, tag: String) {
        runCatching {
            AuditLog(File(context.filesDir, "audit.log"))
                .append(VerdictEngine.evaluate(VerdictEngine.InstallEvent(packageName = context.packageName)), tag, matchedRule = null)
        }
    }
}
