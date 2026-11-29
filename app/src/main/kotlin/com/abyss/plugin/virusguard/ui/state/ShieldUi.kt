package com.abyss.plugin.virusguard.ui.state

import com.abyss.plugin.virusguard.data.EventRecord
import com.abyss.plugin.virusguard.data.QuarantineRecord
import com.abyss.plugin.virusguard.data.ScanRecord
import com.abyss.plugin.virusguard.data.SettingsState
import com.abyss.plugin.virusguard.data.ShieldStats
import com.abyss.plugin.virusguard.engine.PolicyDecision
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.VerdictReport
import kotlinx.coroutines.flow.StateFlow

/** 引擎阶段状态（扫描过程可视化）。 */
enum class StageStatus { PENDING, RUNNING, DONE, SKIPPED }

data class StageState(
    val key: String,
    val label: String,
    val desc: String,
    val status: StageStatus = StageStatus.PENDING,
    val score: Int? = null,
    val note: String? = null,
)

/** 扫描阶段。 */
enum class ScanPhase { IDLE, RUNNING, DONE, FAILED }

/** 单目标扫描的 UI 状态。 */
data class ScanUiState(
    val target: String = "",
    val kind: TargetKind = TargetKind.APK,
    val phase: ScanPhase = ScanPhase.IDLE,
    val stages: List<StageState> = emptyList(),
    val elapsedMs: Long = 0,
    val report: VerdictReport? = null,
    val decision: PolicyDecision? = null,
    val recordedEventId: Long? = null,
    val error: String? = null,
)

/** 全盘扫描（已装应用逐个体检）进度。 */
data class FullScanState(
    val total: Int = 0,
    val done: Int = 0,
    val current: String = "",
    val running: Boolean = false,
    val findings: List<VerdictReport> = emptyList(),
    val lastCompletedAt: Long? = null,
)

/** 一次性提示（Toast 语义，消费即清）。 */
data class UiMessage(val text: String, val detail: String? = null)

/** 全量 UI 状态（单一数据源，屏幕只读）。 */
data class ShieldUi(
    val stats: ShieldStats = ShieldStats(0, 0, 0, 0, 0, 0),
    val settings: SettingsState = SettingsState(),
    val events: List<EventRecord> = emptyList(),
    val eventFilter: EventFilter = EventFilter.ALL,
    val quarantine: List<QuarantineRecord> = emptyList(),
    val recentScans: List<ScanRecord> = emptyList(),
    val whitelist: List<String> = emptyList(),
    val scan: ScanUiState = ScanUiState(),
    val fullScan: FullScanState = FullScanState(),
    val message: UiMessage? = null,
    val engineCount: Int = 10,
) {
    /** 按当前过滤器过滤后的事件。 */
    val filteredEvents: List<EventRecord>
        get() = when (eventFilter) {
            EventFilter.ALL -> events
            else -> events.filter { it.action.name == eventFilter.name }
        }
}

/** 事件页过滤器。 */
enum class EventFilter(val label: String) {
    ALL("全部"),
    BLOCKED("已拦截"),
    QUARANTINED("已隔离"),
    PENDING("待处理"),
    ALLOWED("已放行"),
}

/** 屏幕可调用的全部操作 —— 实现见 [ShieldViewModel]。 */
interface ShieldActions {
    val ui: StateFlow<ShieldUi>
    fun refresh()
    fun setScanTarget(target: String)
    fun setScanKind(kind: TargetKind)
    fun scan()
    fun fullScan(includeSystem: Boolean)
    fun cancelFullScan()
    fun setEventFilter(filter: EventFilter)
    fun quarantineEvent(id: Long)
    fun restoreQuarantine(id: Long)
    fun allowAndTrust(id: Long)
    fun dismissEvent(id: Long)
    fun removeFromWhitelist(packageName: String)
    fun setProtectionLevel(level: ProtectionLevel)
    fun updateSettings(transform: (SettingsState) -> SettingsState)
    fun consumeMessage()
}
