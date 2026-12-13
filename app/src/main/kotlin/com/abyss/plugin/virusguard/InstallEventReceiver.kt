package com.abyss.plugin.virusguard

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventSource
import com.abyss.plugin.virusguard.data.ShieldDb
import com.abyss.plugin.virusguard.data.ShieldRepository
import com.abyss.plugin.virusguard.engine.DisposalAction
import com.abyss.plugin.virusguard.engine.PolicyEngine
import com.abyss.plugin.virusguard.engine.ShieldAnalyzer
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.verdict.AuditLog
import com.abyss.plugin.virusguard.verdict.VerdictEngine

/**
 * 安装事件接收器（N-VIR-001 / E1 广播级 —— v0.2 会话级监听接入前的事件入口）。
 *
 * 「插件装上去却收不到 PACKAGE_ADDED」是双 APK 形态的要害断点：此前 receiver
 * 没有 intent-filter，装上去即聋。现在显式注册（exported=false —— 保护广播仅
 * 系统可发，恶意 App 无法伪造事件喂给判定管线）：
 *
 *  - `PACKAGE_ADDED` / `PACKAGE_REPLACED`：归一化 → Gen-20 判定（白名单快照
 *    硬短路先行）→ 事件落盘 + 审计。**广播在安装完成后到达，只能提示不能回拦**
 *    —— automatic 决策一律降为 NOTIFY 等人工动作，绝不谎报「已拦截 / 已隔离」
 *    （真实拦截 / 静默处置随 v0.2 的 PackageInstaller.Session 会话监听 + 执行器接入）；
 *  - `BOOT_COMPLETED`：冷启动补扫 —— 只复扫此前 BLOCKED / PENDING 的 APK 目标
 *    （C6 反重装复判的复扫半边），全盘扫描随处置面板接入；
 *  - `MY_PACKAGE_REPLACED`：自更新后宿主重新绑定，无需动作（audit 留痕）。
 */
class InstallEventReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED, Intent.ACTION_PACKAGE_REPLACED -> handleInstall(context, intent)
            Intent.ACTION_BOOT_COMPLETED -> rescanFlagged(context)
            Intent.ACTION_MY_PACKAGE_REPLACED -> noteLifecycle(context, "self-updated")
            else -> return
        }
    }

    private fun handleInstall(context: Context, intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        if (pkg == context.packageName) return // 自身安装/更新走 MY_PACKAGE_REPLACED
        // 接收器绝不崩溃：任何异常（存储损坏 / 引擎异常）都收敛为审计留痕
        runCatching {
            val repository = repository(context)
            val input = ThreatInput(
                target = pkg,
                kind = TargetKind.APK,
                packageName = pkg,
                installerPackage = intent.getStringExtra(Intent.EXTRA_INSTALLER_PACKAGE_NAME),
            )
            val report = ShieldAnalyzer.analyze(input, repository.whitelistSnapshot())
            val settings = repository.settingsState()
            val decision = PolicyEngine.decide(report, settings.protectionLevel)
            // 广播路径只能提示：automatic 决策（BLOCK/QUARANTINE）一律降为 NOTIFY，
            // 理由链保留档位建议 —— 「已拦截」必须来自真的拦得住的路径。
            val postInstall = if (decision.automatic) {
                decision.copy(action = DisposalAction.NOTIFY, reason = "安装广播路径仅提示（不能回拦已完成的安装）；${decision.reason}")
            } else {
                decision
            }
            repository.recordVerdict(report, postInstall, EventSource.INSTALL)
            AuditLog(java.io.File(context.filesDir, "audit.log"))
                .append(VerdictEngine.evaluate(VerdictEngine.InstallEvent(packageName = pkg)), pkg, matchedRule = null)
        }.onFailure { noteLifecycle(context, "install-event-failed:${it::class.java.simpleName}") }
    }

    /** 冷启动补扫：只复扫此前被标记的目标（C6 反重装复判；全盘扫描随面板接入）。 */
    private fun rescanFlagged(context: Context) {
        runCatching {
            val repository = repository(context)
            val flagged = repository.events(500)
                .filter { it.action == EventAction.BLOCKED || it.action == EventAction.PENDING }
                .map { it.target }
                .distinct()
                .filter { isInstalled(context, it) }
            flagged.forEach { pkg ->
                val report = ShieldAnalyzer.analyze(ThreatInput.ofPackage(pkg), repository.whitelistSnapshot())
                repository.recordVerdict(report, PolicyEngine.decide(report, repository.settingsState().protectionLevel), EventSource.SCAN)
            }
        }.onFailure { noteLifecycle(context, "boot-rescan-failed:${it::class.java.simpleName}") }
    }

    private fun isInstalled(context: Context, pkg: String): Boolean =
        runCatching { context.packageManager.getPackageInfo(pkg, 0) != null }.getOrDefault(false) &&
            pkg != context.packageName

    private fun noteLifecycle(context: Context, tag: String) {
        // 生命周期 / 失败留痕走 audit.log（接收器无 UI，唯一可观测出口）
        runCatching {
            AuditLog(java.io.File(context.filesDir, "audit.log"))
                .append(VerdictEngine.evaluate(VerdictEngine.InstallEvent(packageName = context.packageName)), tag, matchedRule = null)
        }
    }

    companion object {
        @Volatile
        private var repository: ShieldRepository? = null

        /** 接收器进程内的仓库门面（应用上下文 + 单锁串行的 ShieldDb）。 */
        private fun repository(context: Context): ShieldRepository {
            return repository ?: synchronized(this) {
                repository ?: run {
                    val db = ShieldDb(context.applicationContext)
                    ShieldRepository(events = db, quarantine = db, scans = db, settings = db, whitelist = db)
                        .also { repository = it }
                }
            }
        }
    }
}
