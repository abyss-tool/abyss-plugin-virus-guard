package com.abyss.plugin.virusguard.ui.state

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventSource
import com.abyss.plugin.virusguard.data.SettingsState
import com.abyss.plugin.virusguard.data.ShieldRepository
import com.abyss.plugin.virusguard.engine.DisposalAction
import com.abyss.plugin.virusguard.engine.Gen20Pipeline
import com.abyss.plugin.virusguard.engine.PolicyEngine
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.engine.VerdictReport
import com.abyss.plugin.virusguard.scan.PackageSignalCollector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicLong

/**
 * 屏幕状态持有者 —— 唯一职责：把仓库 / 管线 / 采集器的同步能力编排成 UI 状态。
 *
 * 纪律：
 *  - 所有 IO 走 [Dispatchers.IO]；UI 状态只在 [MutableStateFlow] 上原子更新；
 *  - 扫描动画与真实判定并行：真实报告回来后用逐引擎评分**回填**阶段（不是演动画）；
 *  - 判定落地动作一律来自 [PolicyEngine]（档位策略），UI 不自造处置规则。
 */
class ShieldViewModel(
    private val repo: ShieldRepository,
    private val collector: PackageSignalCollector?,
    private val pipeline: Gen20Pipeline = Gen20Pipeline(),
    private val clock: () -> Long = System::currentTimeMillis,
) : ViewModel(), ShieldActions {

    private val state = MutableStateFlow(ShieldUi(engineCount = pipeline.engineCount))
    override val ui: StateFlow<ShieldUi> = state.asStateFlow()
    private val scanSeq = AtomicLong(0)
    private var fullScanJob: Job? = null

    init {
        refresh()
    }

    /* ── 查询 ────────────────────────────────────────────────────────────── */

    override fun refresh() {
        viewModelScope.launch(Dispatchers.IO) {
            val s = repo.stats()
            val settings = repo.settingsState()
            val events = repo.events(limit = 300)
            val quarantine = repo.activeQuarantine()
            val scans = repo.recentScans(20)
            val whitelist = repo.whitelistPackages()
            state.update { it.copy(stats = s, settings = settings, events = events, quarantine = quarantine, recentScans = scans, whitelist = whitelist) }
        }
    }

    /* ── 单目标扫描 ──────────────────────────────────────────────────────── */

    override fun setScanTarget(target: String) = state.update { it.copy(scan = it.scan.copy(target = target)) }

    override fun setScanKind(kind: TargetKind) = state.update { it.copy(scan = it.scan.copy(kind = kind)) }

    override fun scan() {
        val current = state.value.scan
        val target = current.target.trim()
        if (target.length < 3) {
            state.update { it.copy(message = UiMessage("请输入有效的扫描目标", "包名、文件路径或网址均可（至少 3 个字符）")) }
            return
        }
        if (current.phase == ScanPhase.RUNNING) return
        val seq = scanSeq.incrementAndGet()
        val startedAt = clock()
        state.update {
            it.copy(
                scan = it.scan.copy(
                    phase = ScanPhase.RUNNING,
                    stages = stageTemplate(it.scan.kind),
                    elapsedMs = 0,
                    report = null,
                    decision = null,
                    recordedEventId = null,
                    error = null,
                ),
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            // 计时器
            launch {
                while (isActive && scanSeq.get() == seq && state.value.scan.phase == ScanPhase.RUNNING) {
                    state.update { s -> s.copy(scan = s.scan.copy(elapsedMs = clock() - startedAt)) }
                    delay(120)
                }
            }
            // 阶段推进动画：逐引擎点亮；真实报告回来后按逐引擎评分回填（不是演动画）
            launch {
                var idx = 0
                while (isActive && scanSeq.get() == seq && idx < STAGE_KEYS.size) {
                    val key = STAGE_KEYS[idx]
                    state.update { s ->
                        s.copy(scan = s.scan.copy(stages = s.scan.stages.map { st ->
                            if (st.key == key && st.status == StageStatus.PENDING) st.copy(status = StageStatus.RUNNING) else st
                        }))
                    }
                    idx++
                    delay(STAGE_ANIM_MS)
                }
            }

            val result: Result<VerdictReport> = runCatching {
                val input = buildInput(target, current.kind)
                // 已装应用的 APK：采集真实信号（签名 / 权限 / 结构）替代纯词法判定
                val enriched = if (current.kind == TargetKind.APK && collector != null) {
                    collector.installedApps(includeSystem = true).firstOrNull { it.packageName == target }
                        ?.let { app -> collector.collect(app, com.abyss.plugin.virusguard.engine.ShieldRules.builtin(), computeHash = true) }
                } else {
                    null
                }
                pipeline.analyze(enriched ?: input)
            }
            if (scanSeq.get() != seq) return@launch

            val minDuration = STAGE_ANIM_MS * STAGE_KEYS.size + 240
            val wait = minDuration - (clock() - startedAt)
            if (wait > 0) delay(wait)

            result.fold(
                onSuccess = { report ->
                    val decision = PolicyEngine.decide(report, state.value.settings.protectionLevel)
                    val eventId = repo.recordVerdict(report, decision, EventSource.MANUAL)
                    state.update { s ->
                        s.copy(
                            scan = s.scan.copy(
                                phase = ScanPhase.DONE,
                                elapsedMs = clock() - startedAt,
                                report = report,
                                decision = decision,
                                recordedEventId = eventId,
                                stages = s.scan.stages.map { st ->
                                    report.engines.firstOrNull { it.key == st.key }
                                        ?.let { e -> st.copy(status = StageStatus.DONE, score = e.score, note = e.note) }
                                        ?: st
                                },
                            ),
                            message = UiMessage(
                                when (report.verdict) {
                                    ThreatVerdict.MALICIOUS -> if (decision.action == DisposalAction.ALLOW) "白名单放行" else "已拦截恶意样本"
                                    ThreatVerdict.SUSPICIOUS -> "发现可疑样本"
                                    ThreatVerdict.UNKNOWN -> "无法判定 · 待人工核验"
                                    ThreatVerdict.CLEAN -> "扫描完成：安全"
                                },
                                "置信度 ${report.confidence}% · 融合分 ${report.fusedScore}" +
                                    (report.family?.let { " · 家族 $it" } ?: ""),
                            ),
                        )
                    }
                    refresh()
                },
                onFailure = { error ->
                    state.update { s ->
                        s.copy(
                            scan = s.scan.copy(
                                phase = ScanPhase.FAILED,
                                error = error.message ?: error::class.java.simpleName,
                                stages = s.scan.stages.map { if (it.status == StageStatus.RUNNING) it.copy(status = StageStatus.SKIPPED) else it },
                            ),
                            message = UiMessage("扫描失败", "引擎异常，请重试（fail-closed：未视为安全）"),
                        )
                    }
                },
            )
        }
    }

    /** 由目标字符串构造管线输入（APK 包名 / 文件路径 / URL 词法解析）。 */
    private fun buildInput(target: String, kind: TargetKind): com.abyss.plugin.virusguard.engine.ThreatInput = when (kind) {
        TargetKind.APK -> com.abyss.plugin.virusguard.engine.ThreatInput.ofPackage(target).copy(userWhitelisted = repo.isTrusted(target))
        TargetKind.FILE -> {
            val file = java.io.File(target)
            com.abyss.plugin.virusguard.engine.ThreatInput.ofFile(
                path = target,
                sizeBytes = if (file.exists()) file.length() else null,
                entropy = null,
            )
        }
        TargetKind.URL -> com.abyss.plugin.virusguard.engine.ThreatInput.ofUrl(target)
    }

    /* ── 全盘扫描 ────────────────────────────────────────────────────────── */

    override fun fullScan(includeSystem: Boolean) {
        val collector = collector ?: run {
            state.update { it.copy(message = UiMessage("无法枚举已装应用", "缺少 PackageManager 上下文")) }
            return
        }
        if (state.value.fullScan.running) return
        fullScanJob = viewModelScope.launch(Dispatchers.IO) {
            val apps = runCatching { collector.installedApps(includeSystem) }.getOrElse { emptyList() }
            val rules = com.abyss.plugin.virusguard.engine.ShieldRules.builtin()
            state.update { it.copy(fullScan = FullScanState(total = apps.size, running = true)) }
            val findings = mutableListOf<VerdictReport>()
            val level = state.value.settings.protectionLevel
            for (app in apps) {
                if (!isActive) break
                state.update { it.copy(fullScan = it.fullScan.copy(current = app.label)) }
                val report = runCatching { pipeline.analyze(collector.collect(app, rules)) }.getOrNull() ?: continue
                val decision = PolicyEngine.decide(report, level)
                if (report.verdict != ThreatVerdict.CLEAN) findings += report
                if (decision.action != DisposalAction.ALLOW) {
                    repo.recordVerdict(report, decision, EventSource.SCAN)
                }
                state.update { it.copy(fullScan = it.fullScan.copy(done = it.fullScan.done + 1, findings = findings.toList())) }
            }
            val completed = clock()
            val stats = repo.stats()
            val events = repo.events(limit = 300)
            val scans = repo.recentScans(20)
            state.update {
                it.copy(
                    fullScan = it.fullScan.copy(running = false, current = "", lastCompletedAt = completed),
                    stats = stats,
                    events = events,
                    recentScans = scans,
                    message = UiMessage("全盘扫描完成", "已体检 ${apps.size} 个应用，发现 ${findings.size} 项需要关注"),
                )
            }
        }
    }

    override fun cancelFullScan() {
        fullScanJob?.cancel()
        state.update { it.copy(fullScan = it.fullScan.copy(running = false, current = "")) }
    }

    /* ── 事件 / 隔离 / 白名单 ───────────────────────────────────────────── */

    override fun setEventFilter(filter: EventFilter) = state.update { it.copy(eventFilter = filter) }

    override fun quarantineEvent(id: Long) = mutate("已转入隔离", "组件已冻结，可在隔离区随时恢复") { repo.quarantineEvent(id) }

    override fun restoreQuarantine(id: Long) = mutate("已恢复", "隔离已解除；如需长期信任请在白名单中添加") { repo.restoreQuarantine(id) }

    override fun allowAndTrust(id: Long) = mutate("已放行并加入白名单", "信任的用户决策高于任何规则") { repo.allowAndTrust(id) }

    override fun dismissEvent(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            repo.dismissEvent(id)
            refresh()
        }
    }

    override fun removeFromWhitelist(packageName: String) = mutate("已移出白名单", packageName) { repo.removeFromWhitelist(packageName) }

    /* ── 设置 ────────────────────────────────────────────────────────────── */

    override fun setProtectionLevel(level: ProtectionLevel) {
        viewModelScope.launch(Dispatchers.IO) {
            repo.updateSettings(repo.settingsState().copy(protectionLevel = level))
            refresh()
        }
    }

    override fun updateSettings(transform: (SettingsState) -> SettingsState) {
        viewModelScope.launch(Dispatchers.IO) {
            repo.updateSettings(transform(repo.settingsState()))
            refresh()
        }
    }

    override fun consumeMessage() = state.update { it.copy(message = null) }

    /* ── 工具 ────────────────────────────────────────────────────────────── */

    private fun mutate(title: String, detail: String?, block: () -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            block()
            refresh()
            state.update { it.copy(message = UiMessage(title, detail)) }
        }
    }

    /** 阶段模板：十引擎 + ML 的顺序与文案（与管线一致）。 */
    private fun stageTemplate(kind: TargetKind): List<StageState> = STAGES.map { s ->
        val applicable = when (s.key) {
            "network" -> kind == TargetKind.URL
            "behavior", "detonation" -> kind == TargetKind.APK
            else -> true
        }
        StageState(key = s.key, label = s.label, desc = s.desc, status = if (applicable) StageStatus.PENDING else StageStatus.SKIPPED)
    }

    companion object {
        const val STAGE_ANIM_MS = 320L
        val STAGE_KEYS = listOf("hash", "signature", "heuristic", "entropy", "lineage", "behavior", "detonation", "network", "cloud", "ml")
        val STAGES = listOf(
            Triple("hash", "哈希比对", "SHA-256 精确黑名单 + 布隆预过滤"),
            Triple("signature", "签名与特征", "证书指纹信誉 · 通配特征 · 安装来源"),
            Triple("heuristic", "启发式分析", "权限组合 · 品牌仿冒 · 结构异常"),
            Triple("entropy", "熵值载荷", "高熵加密 / 加壳载荷检测"),
            Triple("lineage", "模糊哈希谱系", "多态变种归因到已知家族"),
            Triple("behavior", "行为画像", "行为原语 ⊇ 滥用序列"),
            Triple("detonation", "模拟引爆", "静态特征 → 动态轨迹推断"),
            Triple("network", "网络信誉", "URL 词法特征（离线）"),
            Triple("cloud", "云情报", "多引擎云查杀（默认关闭）"),
            Triple("ml", "ML 集成", "RiskNet-20 · 18 维逻辑回归"),
        ).map { StageState(key = it.first, label = it.second, desc = it.third, status = StageStatus.SKIPPED) }

        fun factory(repo: ShieldRepository, collector: PackageSignalCollector?): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T = ShieldViewModel(repo, collector) as T
            }
    }
}
