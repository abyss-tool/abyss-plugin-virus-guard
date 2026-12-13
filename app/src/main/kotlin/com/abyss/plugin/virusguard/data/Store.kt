package com.abyss.plugin.virusguard.data

import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import kotlinx.serialization.Serializable

/**
 * 数据层契约 —— 存储接口与记录模型。
 *
 * 纪律：
 *  - 接口纯 Kotlin：仓库门面（[ShieldRepository]）只依赖接口，JVM 单测用内存实现
 *    跑全流程；设备上由 [ShieldDb]（SQLite）实现同一契约；
 *  - 记录全部带时间戳，追加优先：审计语义（改动作 = 状态迁移，不删历史）。
 */

/** 处置状态。 */
enum class EventAction { BLOCKED, QUARANTINED, ALLOWED, PENDING, UNINSTALLED }

/** 事件严重度（UI 语义）。 */
enum class EventSeverity { CRITICAL, WARNING, INFO }

/** 事件来源。 */
enum class EventSource { INSTALL, SCAN, GUARD, MANUAL }

data class EventRecord(
    val id: Long,
    val title: String,
    val target: String,
    val family: String?,
    val severity: EventSeverity,
    val action: EventAction,
    val detail: String,
    val createdAt: Long,
)

data class NewEvent(
    val title: String,
    val target: String,
    val family: String?,
    val severity: EventSeverity,
    val action: EventAction,
    val detail: String,
    val createdAt: Long,
)

interface EventStore {
    fun insert(event: NewEvent): Long
    fun updateAction(id: Long, action: EventAction)
    fun delete(id: Long)
    fun get(id: Long): EventRecord?
    /** 按时间倒序。 */
    fun list(limit: Int = 200, action: EventAction? = null): List<EventRecord>
    fun countSince(action: EventAction, sinceMs: Long): Int
    fun countByAction(): Map<EventAction, Int>
}

/**
 * 隔离方式（冻结形态）。普通隔离永远不在此列；卸载走
 * [ShieldRepository.recordAutoUninstall] —— 以快照记录（APK 副本 + 恢复码）
 * 留存，凭恢复码可在冷却窗口内撤回（N-VIR-007 / C5）。
 */
enum class QuarantineMethod { DISABLE_COMPONENTS, SUSPEND_USER, VAULT_FILE }

data class QuarantineRecord(
    val id: Long,
    val packageName: String,
    val sha256: String,
    val family: String?,
    val confidence: Int,
    val fusedScore: Int,
    val method: QuarantineMethod,
    val frozenAt: Long,
    val restoredAt: Long?,
    /** 卸载快照：APK 副本路径（null = 普通冻结，无卸载）。 */
    val apkSnapshotPath: String? = null,
    /** 卸载快照：签名证书 SHA-256（恢复时重新绑定签名）。 */
    val signerSha256: String? = null,
    /** 卸载快照：恢复码（冷却窗口内凭码重装撤回）。 */
    val recoveryCode: String? = null,
    /** 卸载快照：规则世代（误杀追溯：哪一代规则触发的处置）。 */
    val ruleGeneration: Long? = null,
)

data class NewQuarantine(
    val packageName: String,
    val sha256: String,
    val family: String?,
    val confidence: Int,
    val fusedScore: Int,
    val method: QuarantineMethod,
    val frozenAt: Long,
    val apkSnapshotPath: String? = null,
    val signerSha256: String? = null,
    val recoveryCode: String? = null,
    val ruleGeneration: Long? = null,
)

interface QuarantineStore {
    fun insert(entry: NewQuarantine): Long
    fun markRestored(id: Long, atMs: Long)
    fun remove(id: Long)
    /** 仍在隔离中的记录（按冻结时间倒序）。 */
    fun active(): List<QuarantineRecord>
    fun findByPackage(packageName: String): QuarantineRecord?
}

data class ScanRecord(
    val id: Long,
    val target: String,
    val kind: TargetKind,
    val verdict: ThreatVerdict,
    val confidence: Int,
    val fusedScore: Int,
    val family: String?,
    val sha256: String,
    val reportJson: String,
    val durationMs: Long,
    val createdAt: Long,
)

interface ScanRecordStore {
    fun insert(record: ScanRecord): Long
    fun recent(limit: Int = 20): List<ScanRecord>
    fun count(): Int
}

/** 防护设置（JSON 整体落盘；默认值即安全默认：云情报关闭、只提示优先、自动处置档关闭）。 */
@Serializable
data class SettingsState(
    val protectionLevel: ProtectionLevel = ProtectionLevel.STANDARD,
    val cloudIntel: Boolean = false,
    val behaviorMonitor: Boolean = true,
    val webProtection: Boolean = true,
    val notify: Boolean = true,
    val autoStartGuard: Boolean = true,
    val scanOnInstall: Boolean = true,
    /**
     * 自动处置档（§4「显式档位」）：默认 false —— 默认档不存在任何自动卸载
     * 路径（N-VIR-006 FR-001 原样保留）；开启后 LOCKDOWN + 四条件齐备才允许 L2。
     * 新增字段带默认值，历史 JSON 前向兼容。
     */
    val autoDisposal: Boolean = false,
)

interface SettingsStore {
    fun load(): SettingsState
    fun save(state: SettingsState)
}

interface WhitelistStore {
    fun add(packageName: String, atMs: Long)
    fun remove(packageName: String)
    fun all(): List<String>
    fun contains(packageName: String): Boolean
}

/** 总览统计。 */
data class ShieldStats(
    val blockedToday: Int,
    val quarantined: Int,
    val pending: Int,
    val allowed: Int,
    val scannedTotal: Int,
    val eventsTotal: Int,
)
