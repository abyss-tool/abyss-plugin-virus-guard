package com.abyss.plugin.virusguard.data

import com.abyss.plugin.virusguard.engine.DisposalAction
import com.abyss.plugin.virusguard.engine.PolicyDecision
import com.abyss.plugin.virusguard.engine.Severity
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.engine.VerdictReport
import com.abyss.plugin.virusguard.engine.WhitelistLedger
import com.abyss.plugin.virusguard.engine.WhitelistSnapshot
import com.abyss.plugin.virusguard.verdict.VerdictEngine
import kotlinx.serialization.json.Json

/**
 * 仓库门面 —— UI / 服务层唯一的数据入口。
 *
 * 纯逻辑、只依赖存储接口：JVM 单测用 [InMemoryStores] 跑全流程。
 *
 * 处置语义（N-VIR-006 默认档 + N-VIR-007 显式档位）：
 *  - 判定落地 = 写事件（+ 扫描记录）；动作来自策略裁决，不来自本类；
 *  - 隔离 = 新增隔离记录 + 事件迁移到 QUARANTINED；恢复 = 标记 restoredAt + 事件迁移到 ALLOWED；
 *  - 放行并信任 = 写白名单 + 事件迁移到 ALLOWED；
 *  - 卸载 = **只在显式自动处置档 + 四条件齐备时**由 [recordAutoUninstall] 落地 ——
 *    卸载前必有 APK 快照与恢复码（[UninstallSnapshot]），冷却窗口内凭恢复码可撤回；
 *    默认档没有任何自动卸载路径。
 */
class ShieldRepository(
    private val events: EventStore,
    private val quarantine: QuarantineStore,
    private val scans: ScanRecordStore,
    private val settings: SettingsStore,
    private val whitelist: WhitelistStore,
    private val ledger: WhitelistLedger = WhitelistLedger(),
    private val clock: () -> Long = System::currentTimeMillis,
) {
    /* ── 查询 ────────────────────────────────────────────────────────────── */

    fun events(limit: Int = 200, action: EventAction? = null): List<EventRecord> = events.list(limit, action)

    fun event(id: Long): EventRecord? = events.get(id)

    fun activeQuarantine(): List<QuarantineRecord> = quarantine.active()

    fun recentScans(limit: Int = 20): List<ScanRecord> = scans.recent(limit)

    fun settingsState(): SettingsState = settings.load()

    fun updateSettings(state: SettingsState) = settings.save(state)

    fun whitelistPackages(): List<String> = whitelist.all()

    fun isTrusted(packageName: String): Boolean = whitelist.contains(packageName)

    /** 白名单快照（N-WL-001）：判定管线硬短路 / 跨 APK 下发只读这个事实源。 */
    fun whitelistSnapshot(): WhitelistSnapshot = ledger.snapshot()

    /** 按签名证书加白（主键 = 证书指纹；包名迁移 + 审计由账本语义承载）。 */
    fun trustByCertificate(certSha256: String, packageName: String) =
        ledger.addByCertificate(certSha256, packageName)

    /** 存量迁移：取不到签名证书的 legacy 包名条目 → 待确认（不授予任何豁免）。 */
    fun migrateLegacyWhitelist(packages: List<String>): Int {
        packages.forEach { ledger.importLegacyPackage(it) }
        return packages.size
    }

    fun stats(): ShieldStats {
        val since = clock() - DAY_MS
        val byAction = events.countByAction()
        return ShieldStats(
            blockedToday = events.countSince(EventAction.BLOCKED, since),
            quarantined = quarantine.active().size,
            pending = byAction[EventAction.PENDING] ?: 0,
            allowed = byAction[EventAction.ALLOWED] ?: 0,
            scannedTotal = scans.count(),
            eventsTotal = byAction.values.sum(),
        )
    }

    /* ── 写入 ────────────────────────────────────────────────────────────── */

    /** 判定落地：扫描记录 + 事件（动作来自策略裁决）；返回事件 id（CLEAN 不产生事件时返回 null）。 */
    fun recordVerdict(report: VerdictReport, decision: PolicyDecision, source: EventSource): Long? {
        scans.insert(
            ScanRecord(
                id = 0,
                target = report.target,
                kind = report.kind,
                verdict = report.verdict,
                confidence = report.confidence,
                fusedScore = report.fusedScore,
                family = report.family,
                sha256 = report.sha256,
                reportJson = ReportJson.encode(report),
                durationMs = report.durationMs,
                createdAt = report.createdAt,
            ),
        )
        val severity = severityOf(report.verdict)
        val action = when (decision.action) {
            DisposalAction.ALLOW -> EventAction.ALLOWED
            DisposalAction.BLOCK -> EventAction.BLOCKED
            DisposalAction.QUARANTINE -> EventAction.QUARANTINED
            DisposalAction.NOTIFY -> EventAction.PENDING
            DisposalAction.UNINSTALL -> EventAction.UNINSTALLED
        }
        if (report.verdict == ThreatVerdict.CLEAN && !report.whitelisted && source != EventSource.MANUAL) {
            return null
        }
        val title = titleOf(report, decision.action, source)
        if (decision.action == DisposalAction.QUARANTINE && report.kind == TargetKind.APK) {
            quarantine.insert(
                NewQuarantine(
                    packageName = report.target,
                    sha256 = report.sha256,
                    family = report.family,
                    confidence = report.confidence,
                    fusedScore = report.fusedScore,
                    method = QuarantineMethod.DISABLE_COMPONENTS,
                    frozenAt = report.createdAt,
                ),
            )
        }
        return events.insert(
            NewEvent(
                title = title,
                target = report.target,
                family = report.family,
                severity = severity,
                action = action,
                detail = detailOf(report, decision),
                createdAt = report.createdAt,
            ),
        )
    }

    /** 把待处理 / 已拦截事件转入隔离（用户显式动作）。 */
    fun quarantineEvent(eventId: Long): Boolean {
        val event = events.get(eventId) ?: return false
        if (event.action == EventAction.ALLOWED || event.action == EventAction.QUARANTINED) return false
        val now = clock()
        if (quarantine.findByPackage(event.target) == null) {
            quarantine.insert(
                NewQuarantine(
                    packageName = event.target,
                    sha256 = "",
                    family = event.family,
                    confidence = 0,
                    fusedScore = 0,
                    method = QuarantineMethod.DISABLE_COMPONENTS,
                    frozenAt = now,
                ),
            )
        }
        events.updateAction(eventId, EventAction.QUARANTINED)
        return true
    }

    /** 恢复：解除隔离 + 事件迁移到 ALLOWED（不自动加入白名单 —— 信任是另一次显式决策）。 */
    fun restoreQuarantine(quarantineId: Long): Boolean {
        val record = quarantine.active().firstOrNull { it.id == quarantineId } ?: return false
        quarantine.markRestored(quarantineId, clock())
        events.list(500).firstOrNull { it.target == record.packageName && it.action == EventAction.QUARANTINED }
            ?.let { events.updateAction(it.id, EventAction.ALLOWED) }
        return true
    }

    fun removeQuarantineRecord(quarantineId: Long) = quarantine.remove(quarantineId)

    /** 放行并信任：白名单 + 事件迁移到 ALLOWED。有签名证书时一并登记到账本（N-WL-001 主键升级）。 */
    fun allowAndTrust(eventId: Long, signerCertSha256: String? = null): Boolean {
        val event = events.get(eventId) ?: return false
        whitelist.add(event.target, clock())
        if (signerCertSha256 != null && WhitelistLedger.isCertSha256(signerCertSha256)) {
            ledger.addByCertificate(signerCertSha256, event.target)
        }
        events.updateAction(eventId, EventAction.ALLOWED)
        return true
    }

    fun removeFromWhitelist(packageName: String) = whitelist.remove(packageName)

    fun dismissEvent(eventId: Long) = events.delete(eventId)

    /* ── 自动卸载（N-VIR-007 / C5 —— 显式档位专用，默认档不可达）────────── */

    /** 卸载快照：执行侧在 L2 之前必须备好的可撤回凭据（四条件之一）。 */
    data class UninstallSnapshot(
        val packageName: String,
        /** APK 副本入库路径（恢复码重装的来源）。 */
        val apkSnapshotPath: String,
        val signerSha256: String?,
        val recoveryCode: String,
        val ruleGeneration: Long,
    )

    /**
     * 自动卸载落地（只在 [PolicyEngine] 裁决 UNINSTALL 后调用）：
     * 快照隔离记录（[QuarantineMethod.VAULT_FILE]）+ 扫描记录 + UNINSTALLED 事件。
     * 真实卸载命令（pm uninstall / 清残余）由执行器随 v0.2 会话监听接入 ——
     * 本门面只负责「账实一致」：没有快照就没有卸载记录，凭恢复码可查可撤。
     */
    fun recordAutoUninstall(report: VerdictReport, snapshot: UninstallSnapshot): Long {
        quarantine.insert(
            NewQuarantine(
                packageName = report.target,
                sha256 = report.sha256,
                family = report.family,
                confidence = report.confidence,
                fusedScore = report.fusedScore,
                method = QuarantineMethod.VAULT_FILE,
                frozenAt = clock(),
                apkSnapshotPath = snapshot.apkSnapshotPath,
                signerSha256 = snapshot.signerSha256,
                recoveryCode = snapshot.recoveryCode,
                ruleGeneration = snapshot.ruleGeneration,
            ),
        )
        val decision = PolicyDecision(
            action = DisposalAction.UNINSTALL,
            legacy = VerdictEngine.Verdict.REVIEW,
            reason = "自动处置档：四条件齐备（决定性证据 + 候选唯一 + 白名单未命中 + 快照恢复码）",
            automatic = true,
        )
        return recordVerdict(report, decision, EventSource.GUARD) ?: -1L
    }

    /** 凭恢复码查快照记录（面板展示 / 撤回入口）。 */
    fun recoveryRecord(recoveryCode: String): QuarantineRecord? =
        quarantine.active().firstOrNull { it.recoveryCode == recoveryCode }

    /**
     * 凭恢复码撤回：冷却窗口（24 小时）内有效 —— 标记恢复 + 事件迁移 ALLOWED。
     * 真实重装由执行器随处置面板接入；本门面保证「恢复码不是文案」：
     * 窗口内必可查、必可标记恢复。
     */
    fun restoreByRecoveryCode(recoveryCode: String): Boolean {
        val record = recoveryRecord(recoveryCode) ?: return false
        if (clock() - record.frozenAt > RECOVERY_WINDOW_MS) return false
        quarantine.markRestored(record.id, clock())
        events.list(500).firstOrNull { it.target == record.packageName && it.action == EventAction.UNINSTALLED }
            ?.let { events.updateAction(it.id, EventAction.ALLOWED) }
        return true
    }

    /* ── 文案 ────────────────────────────────────────────────────────────── */

    fun severityOf(verdict: ThreatVerdict): EventSeverity = when (verdict) {
        ThreatVerdict.MALICIOUS -> EventSeverity.CRITICAL
        ThreatVerdict.SUSPICIOUS, ThreatVerdict.UNKNOWN -> EventSeverity.WARNING
        ThreatVerdict.CLEAN -> EventSeverity.INFO
    }

    private fun titleOf(report: VerdictReport, action: DisposalAction, source: EventSource): String {
        val family = report.family?.let { " · $it" }.orEmpty()
        return when (action) {
            DisposalAction.BLOCK -> if (source == EventSource.INSTALL) "安装会话已拦截$family" else "威胁已阻断$family"
            DisposalAction.QUARANTINE -> "已隔离冻结$family"
            DisposalAction.ALLOW -> "白名单放行"
            DisposalAction.UNINSTALL -> "已自动卸载并留存快照$family（冷却窗口内凭恢复码可撤回）"
            DisposalAction.NOTIFY -> when (report.verdict) {
                ThreatVerdict.MALICIOUS -> "发现恶意样本$family"
                ThreatVerdict.SUSPICIOUS -> "发现可疑样本$family"
                ThreatVerdict.UNKNOWN -> "无法判定 · 待人工核验"
                ThreatVerdict.CLEAN -> "扫描完成 · 安全"
            }
        }
    }

    private fun detailOf(report: VerdictReport, decision: PolicyDecision): String {
        val lineage = report.lineage?.let { "，谱系 ${it.family} ${it.similarity}%" }.orEmpty()
        val top = report.signals.filter { it.severity != Severity.CLEAN }
            .take(2).joinToString("；") { it.message }
        val head = "置信度 ${report.confidence}% · 融合分 ${report.fusedScore}$lineage"
        return listOf(head, decision.reason, top).filter { it.isNotEmpty() }.joinToString("｜")
    }

    companion object {
        private const val DAY_MS = 24L * 60 * 60 * 1000

        /** 恢复码冷却窗口（C5）：卸载后 24 小时内凭码可撤回。 */
        const val RECOVERY_WINDOW_MS: Long = DAY_MS
    }
}

/** 扫描报告 JSON（kotlinx-serialization；未知字段忽略，前向兼容）。 */
object ReportJson {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    fun encode(report: VerdictReport): String = json.encodeToString(VerdictReport.serializer(), report)
    fun decode(text: String): VerdictReport? = runCatching { json.decodeFromString(VerdictReport.serializer(), text) }.getOrNull()
}
