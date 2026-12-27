package com.abyss.plugin.virusguard.ui

import android.content.Context
import com.abyss.plugin.virusguard.data.EventRecord
import com.abyss.plugin.virusguard.data.QuarantineRecord
import com.abyss.plugin.virusguard.data.SettingsState
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.guard.ApkCollector
import com.abyss.plugin.virusguard.guard.GuardCommands
import com.abyss.plugin.virusguard.guard.GuardRuntime
import com.abyss.plugin.virusguard.guard.GuardSelfProtect
import com.abyss.plugin.virusguard.guard.GuardSentinel
import com.abyss.plugin.virusguard.guard.GuardTriggerService
import com.abyss.plugin.virusguard.guard.ShellResult
import com.abyss.plugin.virusguard.guard.ShizukuState
import com.abyss.plugin.virusguard.guard.UnifiedScanner
import com.abyss.plugin.virusguard.pipeline.InstallEventBus
import com.abyss.plugin.virusguard.pipeline.InstallMonitorMode
import com.abyss.plugin.virusguard.pipeline.SignatureFreshness
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** 一次扫描命中的 UI 模型（融合报告 + 应用可读信息）。 */
data class Finding(
    val packageName: String,
    val appLabel: String,
    val apkSizeBytes: Long,
    val sha256: String,
    val report: com.abyss.plugin.virusguard.engine.VerdictReport,
    val hostReasons: List<String>,
    val riskLabel: String,
    val whitelisted: Boolean,
) {
    val verdict: ThreatVerdict get() = report.verdict
}

data class ScanState(
    val running: Boolean = false,
    val scanned: Int = 0,
    val total: Int = 0,
    val current: String = "",
    val findings: List<Finding> = emptyList(),
    val scannedTotal: Int = 0,
    val cancelled: Boolean = false,
)

data class GuardUiState(
    val prefs: GuardPrefs = GuardPrefs.DEFAULT,
    val engine: SettingsState = SettingsState(),
    val events: List<EventRecord> = emptyList(),
    val quarantine: List<QuarantineRecord> = emptyList(),
    val stats: com.abyss.plugin.virusguard.data.ShieldStats? = null,
    val scan: ScanState = ScanState(),
    val shizuku: ShizukuState = ShizukuState.NotRunning,
    val monitorMode: InstallMonitorMode = InstallMonitorMode.DISABLED,
    val signatureFreshness: SignatureFreshness = SignatureFreshness.UNKNOWN,
    val signatureEntries: Int = 0,
    val rejectedPacks: List<Pair<String, String>> = emptyList(),
    val message: String? = null,
    val messageIsError: Boolean = false,
)

/** 平台设置快照（镜像 guard.GuardPrefs，UI 层只读）。 */
typealias GuardPrefs = com.abyss.plugin.virusguard.guard.GuardPrefs

/**
 * 页面状态持有者（手动 DI；Activity 作用域，离开页面即释放）。
 * 所有数据经 [GuardRuntime] 的仓库 / 设置 / 指令通道，不绕过统一裁决器。
 */
class GuardController(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val _state = MutableStateFlow(GuardUiState())
    val state: StateFlow<GuardUiState> = _state
    private var scanJob: Job? = null

    fun start() {
        GuardRuntime.init(context)
        refresh()
        observeRuntime()
    }

    fun stop() {
        scope.cancel()
    }

    private fun observeRuntime() {
        scope.launch {
            GuardRuntime.settings.flow.collect { p ->
                _state.value = _state.value.copy(prefs = p)
            }
        }
    }

    /** 全量刷新（进入页面 / 变更后）。 */
    fun refresh() {
        val rt = GuardRuntime
        scope.launch(Dispatchers.IO) {
            val engine = rt.repository.settingsState()
            val events = rt.repository.events(300)
            val quarantine = rt.repository.activeQuarantine()
            val stats = rt.repository.stats()
            val freshness = rt.signatureDb.freshness(System.currentTimeMillis())
            _state.value = _state.value.copy(
                engine = engine,
                events = events,
                quarantine = quarantine,
                stats = stats,
                shizuku = rt.runner.state(),
                monitorMode = InstallEventBus.currentMode(),
                signatureFreshness = freshness.freshness,
                signatureEntries = rt.signatureDb.entryCount(),
            )
        }
    }

    private fun say(message: String?, isError: Boolean = false) {
        _state.value = _state.value.copy(message = message, messageIsError = isError)
    }

    fun consumeMessage() {
        _state.value = _state.value.copy(message = null)
    }

    fun showMessage(text: String, isError: Boolean = false) = say(text, isError)

    // ── 扫描 ────────────────────────────────────────────────────────────

    fun startScan() {
        if (_state.value.scan.running) return
        scanJob = scope.launch {
            _state.value = _state.value.copy(scan = ScanState(running = true))
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    GuardRuntime.scanAll(
                        onProgress = { scanned, total, current ->
                            _state.value = _state.value.copy(scan = _state.value.scan.copy(scanned = scanned, total = total, current = current))
                        },
                        shouldStop = { _state.value.scan.cancelled },
                    )
                }
            }
            result.fold(
                onSuccess = { list ->
                    val findings = list.mapNotNull { (c, u) -> c.toFinding(u) }
                    val interesting = findings.filter { it.verdict != ThreatVerdict.CLEAN || it.riskLabel != "安全" }
                    _state.value = _state.value.copy(
                        scan = ScanState(running = false, scanned = list.size, total = list.size, findings = interesting, scannedTotal = list.size),
                    )
                    say(if (interesting.isEmpty()) "扫描完成：${list.size} 个应用未见风险信号" else "扫描完成：${interesting.size} 项风险信号")
                    refresh()
                },
                onFailure = {
                    _state.value = _state.value.copy(scan = ScanState(running = false))
                    say("扫描失败：${it.message ?: it::class.java.simpleName}", isError = true)
                },
            )
        }
    }

    fun cancelScan() {
        _state.value = _state.value.copy(scan = _state.value.scan.copy(cancelled = true))
    }

    private fun ApkCollector.Collected.toFinding(u: UnifiedScanner.Unified): Finding? {
        if (packageName == context.packageName) return null
        val wl = GuardRuntime.repository.isTrusted(packageName) || u.report.whitelisted
        return Finding(
            packageName = packageName,
            appLabel = appLabel,
            apkSizeBytes = apkSizeBytes,
            sha256 = u.report.sha256,
            report = u.report,
            hostReasons = u.host?.reasons?.map { it.message }.orEmpty(),
            riskLabel = com.abyss.plugin.virusguard.guard.GuardRisk.levelLabel(risk.level),
            whitelisted = wl,
        )
    }

    // ── 处置 ────────────────────────────────────────────────────────────

    private fun runCommand(command: String, okMessage: String) {
        scope.launch {
            val result = GuardRuntime.runner.exec(command)
            result.fold(
                onSuccess = { r: ShellResult ->
                    say(if (r.isSuccess) okMessage else "处置未成功：${(r.stderr.ifBlank { r.stdout }).trim().take(160).ifBlank { "系统返回非零退出码" }}", isError = !r.isSuccess)
                    refresh()
                },
                onFailure = { say("处置失败：${it.message}", isError = true) },
            )
        }
    }

    fun forceStop(pkg: String) = runCommand(GuardCommands.forceStop(pkg), "已强制停止 $pkg")

    fun purge(pkg: String) {
        if (GuardRuntime.settings.packageWhitelist.contains(pkg)) {
            say("$pkg 在白名单中，已拒绝处置（先移出白名单）", isError = true)
            return
        }
        runCommand(GuardCommands.purgeSequence(pkg), "已处置（停止 + 停用 + 卸载 + 清数据）：$pkg")
    }

    fun requestShizukuPermission() {
        GuardRuntime.runner.requestPermission()
        say("已发起 Shizuku 授权请求，请在 Shizuku 的「授权管理」中允许本插件")
    }

    fun refreshShizuku() {
        _state.value = _state.value.copy(shizuku = GuardRuntime.runner.state())
    }

    // ── 白名单 / 隔离 ───────────────────────────────────────────────────

    fun trustPackage(pkg: String, signerSha256: String?) {
        scope.launch(Dispatchers.IO) {
            GuardRuntime.settings.addToWhitelist(pkg)
            if (!signerSha256.isNullOrBlank()) {
                runCatching { GuardRuntime.repository.trustByCertificate(signerSha256, pkg) }
            }
            say("已加入白名单：$pkg")
            refresh()
        }
    }

    fun untrustPackage(pkg: String) {
        scope.launch(Dispatchers.IO) {
            GuardRuntime.settings.removeFromWhitelist(pkg)
            say("已移出白名单：$pkg")
            refresh()
        }
    }

    fun allowHash(sha256: String) {
        scope.launch(Dispatchers.IO) {
            GuardRuntime.settings.addHashToWhitelist(sha256)
            GuardRuntime.onHashWhitelistChanged()
            say("已加入哈希白名单")
            refresh()
        }
    }

    fun restoreQuarantine(id: Long) {
        scope.launch(Dispatchers.IO) {
            val ok = GuardRuntime.repository.restoreQuarantine(id)
            say(if (ok) "已解除隔离（未自动加入白名单）" else "解除隔离失败", isError = !ok)
            refresh()
        }
    }

    fun dismissEvent(id: Long) {
        scope.launch(Dispatchers.IO) {
            GuardRuntime.repository.dismissEvent(id)
            refresh()
        }
    }

    // ── 设置 ────────────────────────────────────────────────────────────

    fun setProtectionLevel(level: ProtectionLevel) {
        scope.launch(Dispatchers.IO) {
            val s = GuardRuntime.repository.settingsState()
            GuardRuntime.repository.updateSettings(s.copy(protectionLevel = level))
            refresh()
        }
    }

    fun updateEngine(block: (SettingsState) -> SettingsState) {
        scope.launch(Dispatchers.IO) {
            GuardRuntime.repository.updateSettings(block(GuardRuntime.repository.settingsState()))
            GuardRuntime.onCloudToggleChanged()
            refresh()
        }
    }

    fun setAutoGuard(on: Boolean) {
        GuardRuntime.settings.autoGuard = on
        if (on) {
            GuardTriggerService.start(context)
            GuardSentinel.arm(context)
        } else {
            GuardSentinel.disarm(context)
            GuardTriggerService.stop(context)
        }
    }

    fun setSelfProtect(on: Boolean, level: String? = null) {
        GuardRuntime.settings.selfProtect = on
        if (level != null) GuardRuntime.settings.selfProtectLevel = level
        if (on) {
            GuardSentinel.arm(context)
            if ((level ?: GuardRuntime.settings.selfProtectLevel) == GuardSelfProtect.LEVEL_MAXIMUM) {
                GuardTriggerService.start(context)
            }
        } else {
            GuardSentinel.disarm(context)
        }
    }

    /** 唤出应急拦截面板（悬浮窗权限缺失时先引导授权，不谎报已唤出）。 */
    fun openEmergencyPanel() {
        if (!android.provider.Settings.canDrawOverlays(context)) {
            requestOverlayPermission()
            return
        }
        runCatching { context.startForegroundService(android.content.Intent(context, com.abyss.plugin.virusguard.guard.GuardOverlayService::class.java)) }
            .onFailure { say("应急面板拉起失败：${it.message}", isError = true) }
    }

    fun requestOverlayPermission() {
        runCatching {
            context.startActivity(android.content.Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION, android.net.Uri.parse("package:${context.packageName}")))
        }
        say("请在系统设置中允许「显示在其他应用上层」")
    }

    fun openAppSettings(pkg: String) {
        runCatching {
            context.startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.parse("package:$pkg")))
        }
    }

    fun importRulePack(name: String, bytes: ByteArray, signature: String): Boolean {
        val dir = java.io.File(context.filesDir, "rulepacks")
        val ok = runCatching {
            dir.mkdirs()
            java.io.File(dir, name).writeBytes(bytes)
            java.io.File(dir, "$name.minisig").writeText(signature)
            val rejected = GuardRuntime.loadRulePacks()
            rejected.none { it.first == name }
        }.getOrDefault(false)
        say(if (ok) "规则包已验签并生效：$name" else "规则包验签失败或格式非法，已整包拒绝：$name", isError = !ok)
        return ok
    }

    fun setTriggerEnabled(on: Boolean) {
        GuardRuntime.settings.triggerEnabled = on
    }

    fun setTriggerClicks(count: Int) {
        GuardRuntime.settings.triggerClicks = count
    }

    fun setTriggerWindowMs(ms: Int) {
        GuardRuntime.settings.triggerWindowMs = ms
    }

    fun setDefaultAction(action: String) {
        GuardRuntime.settings.defaultAction = action
    }

    fun hasCloudApiKey(): Boolean = !GuardRuntime.cloudApiKey().isNullOrBlank()

    /** 读取 SAF Uri 的字节（规则包 / 签名文件）。 */
    fun readBytes(uri: android.net.Uri): ByteArray =
        context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: ByteArray(0)

    fun readText(uri: android.net.Uri): String = readBytes(uri).toString(Charsets.UTF_8)

    fun setCloudApiKey(key: String?) {
        GuardRuntime.setCloudApiKey(key)
        GuardRuntime.onCloudToggleChanged()
    }
}
