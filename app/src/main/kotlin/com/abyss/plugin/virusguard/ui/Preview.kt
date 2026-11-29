package com.abyss.plugin.virusguard.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventRecord
import com.abyss.plugin.virusguard.data.EventSeverity
import com.abyss.plugin.virusguard.data.QuarantineMethod
import com.abyss.plugin.virusguard.data.QuarantineRecord
import com.abyss.plugin.virusguard.data.SettingsState
import com.abyss.plugin.virusguard.data.ShieldStats
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.ui.state.EventFilter
import com.abyss.plugin.virusguard.ui.state.FullScanState
import com.abyss.plugin.virusguard.ui.state.ScanPhase
import com.abyss.plugin.virusguard.ui.state.ScanUiState
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.state.ShieldUi
import com.abyss.plugin.virusguard.ui.state.StageState
import com.abyss.plugin.virusguard.ui.state.StageStatus
import com.abyss.plugin.virusguard.ui.theme.ShieldTheme
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** 应用根布局预览（带系统栏，便于核对 edge-to-edge insets）。 */
@Preview(showBackground = true, showSystemUi = true)
@Composable
fun ShieldAppPreview() {
    ShieldTheme {
        ShieldApp(actions = PreviewActions.create())
    }
}

@Preview(showBackground = true, heightDp = 1400)
@Composable
fun ScanScreenPreview() {
    ShieldTheme {
        ShieldApp(actions = PreviewActions.create())
    }
}

@Preview(showBackground = true, heightDp = 1200)
@Composable
fun EventsScreenPreview() {
    ShieldTheme {
        ShieldApp(actions = PreviewActions.create())
    }
}

/**
 * 预览专用 actions：静态样例状态 + 所有操作为 no-op（预览不跑协程 / 数据库）。
 * 仅在预览源集使用；运行时由 [com.abyss.plugin.virusguard.ui.state.ShieldViewModel] 提供。
 */
private object PreviewActions {

    fun create(): ShieldActions {
        val now = System.currentTimeMillis()
        val events = listOf(
            EventRecord(1, "安装会话已拦截 · banking-trojan", "com.bank.update.svc", "banking-trojan", EventSeverity.CRITICAL, EventAction.BLOCKED,
                "置信度 94% · 融合分 88，谱系 banking-trojan 86%", now - 5 * 60_000),
            EventRecord(2, "发现可疑样本 · phishing", "alipay-account.verify-free.top", "phishing", EventSeverity.WARNING, EventAction.PENDING,
                "置信度 71% · 融合分 52", now - 32 * 60_000),
            EventRecord(3, "已隔离冻结 · ransomware", "com.screen.locker.pro", "ransomware", EventSeverity.CRITICAL, EventAction.QUARANTINED,
                "置信度 96% · 融合分 91", now - 3 * 3_600_000),
            EventRecord(4, "扫描完成 · 安全", "com.android.settings", null, EventSeverity.INFO, EventAction.ALLOWED, "置信度 92%", now - 5 * 3_600_000),
        )
        val ui = ShieldUi(
            stats = ShieldStats(blockedToday = 3, quarantined = 1, pending = 2, allowed = 5, scannedTotal = 27, eventsTotal = 14),
            settings = SettingsState(protectionLevel = ProtectionLevel.STANDARD),
            events = events,
            quarantine = listOf(
                QuarantineRecord(1, "com.screen.locker.pro", "55".repeat(32), "ransomware", 96, 91, QuarantineMethod.DISABLE_COMPONENTS, now - 3 * 3_600_000, null),
            ),
            whitelist = listOf("com.example.notes"),
            scan = ScanUiState(
                target = "com.bank.update.svc",
                kind = TargetKind.APK,
                phase = ScanPhase.DONE,
                stages = com.abyss.plugin.virusguard.ui.state.ShieldViewModel.STAGES.map {
                    StageState(it.key, it.label, it.desc, StageStatus.DONE, score = 20, note = it.desc)
                },
                elapsedMs = 3_420,
                report = sampleReport(),
            ),
            fullScan = FullScanState(total = 186, done = 186, findings = emptyList(), lastCompletedAt = now - 86_400_000),
        )
        return object : ShieldActions {
            private val flow = MutableStateFlow(ui.copy(eventFilter = EventFilter.ALL))
            override val ui: StateFlow<ShieldUi> = flow.asStateFlow()
            override fun refresh() = Unit
            override fun setScanTarget(target: String) {
                flow.value = flow.value.copy(scan = flow.value.scan.copy(target = target))
            }
            override fun setScanKind(kind: TargetKind) = Unit
            override fun scan() = Unit
            override fun fullScan(includeSystem: Boolean) = Unit
            override fun cancelFullScan() = Unit
            override fun setEventFilter(filter: EventFilter) {
                flow.value = flow.value.copy(eventFilter = filter)
            }
            override fun quarantineEvent(id: Long) = Unit
            override fun restoreQuarantine(id: Long) = Unit
            override fun allowAndTrust(id: Long) = Unit
            override fun dismissEvent(id: Long) = Unit
            override fun removeFromWhitelist(packageName: String) = Unit
            override fun setProtectionLevel(level: ProtectionLevel) = Unit
            override fun updateSettings(transform: (SettingsState) -> SettingsState) {
                flow.value = flow.value.copy(settings = transform(flow.value.settings))
            }
            override fun consumeMessage() = Unit
        }
    }

    private fun sampleReport(): com.abyss.plugin.virusguard.engine.VerdictReport {
        val engines = com.abyss.plugin.virusguard.ui.state.ShieldViewModel.STAGES.mapIndexed { i, s ->
            com.abyss.plugin.virusguard.engine.EngineScore(s.key, s.label, listOf(2, 100, 100, 74, 86, 85, 100, 0, 0, 97)[i], s.desc, 1.0, if (i == 7 || i == 8) 0 else 80)
        }
        val signals = engines.filter { it.confidence > 0 }.map {
            com.abyss.plugin.virusguard.engine.Signal("gen20:${it.key}", com.abyss.plugin.virusguard.engine.Severity.MALICIOUS, "${it.label}：${it.note}", it.weight)
        }
        return com.abyss.plugin.virusguard.engine.VerdictReport(
            id = "preview", target = "com.bank.update.svc", kind = TargetKind.APK, verdict = ThreatVerdict.MALICIOUS,
            confidence = 94, fusedScore = 88, family = "banking-trojan",
            lineage = com.abyss.plugin.virusguard.engine.LineageMatch("banking-trojan", 86),
            sha256 = "11".repeat(32), engines = engines, signals = signals,
            traces = listOf(com.abyss.plugin.virusguard.engine.Trace("detonation:det-bank-sms", "模拟引爆：短信拦截 + 无障碍自动操作 —— 银行木马轨迹", 80, "banking-trojan")),
            whitelisted = false, durationMs = 3_180, createdAt = System.currentTimeMillis(),
        )
    }
}
