package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.guard.ShizukuState
import com.abyss.plugin.virusguard.pipeline.InstallMonitorMode
import com.abyss.plugin.virusguard.pipeline.SignatureFreshness
import com.abyss.plugin.virusguard.ui.GuardController
import com.abyss.plugin.virusguard.ui.GuardUiState
import com.abyss.plugin.virusguard.ui.components.GuardIcons
import com.abyss.plugin.virusguard.ui.components.InfoCard
import com.abyss.plugin.virusguard.ui.components.StatCard
import com.abyss.plugin.virusguard.ui.components.VerdictTone
import com.abyss.plugin.virusguard.ui.components.tone
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 概览页：防护状态主卡（M3 Card · filled）→ 快捷动作（FilledTonalButton）→ 监听能力 ListItem →
 * 统计 StatCard（ElevatedCard）→ 特征库新鲜度 InfoCard。
 */
@Composable
fun DashboardScreen(state: GuardUiState, controller: GuardController, onNavigate: (String) -> Unit) {
    val cs = MaterialTheme.colorScheme
    val active = state.prefs.autoGuard
    val stats = state.stats
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = if (active) cs.primaryContainer else cs.surfaceVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(20.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            if (active) GuardIcons.ShieldCheck else GuardIcons.ShieldWarning,
                            contentDescription = null,
                            tint = if (active) cs.onPrimaryContainer else cs.onSurfaceVariant,
                            modifier = Modifier.size(36.dp),
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = if (active) "实时防护已开启" else "实时防护已关闭",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = if (active) "安装事件即时裁决 · 连击音量键应急" else "开启后监听安装事件并常驻应急触发",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (active) cs.onPrimaryContainer else cs.onSurfaceVariant,
                            )
                        }
                        AssistChip(
                            onClick = { onNavigate("settings") },
                            label = { Text(state.engine.protectionLevel.label) },
                            leadingIcon = { Icon(GuardIcons.Shield, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        )
                    }
                    Spacer(Modifier.height(16.dp))
                    // 防护覆盖度：三个维度（守护常驻 / 安装监听 / 处置通道）各占 1/3
                    val coverage = listOf(active, state.monitorMode != InstallMonitorMode.DISABLED, state.shizuku.ready).count { it }
                    LinearProgressIndicator(
                        progress = { coverage / 3f },
                        modifier = Modifier.fillMaxWidth().height(8.dp),
                        trackColor = if (active) cs.primary.copy(alpha = 0.25f) else cs.surface,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "防护覆盖 $coverage / 3 · " + listOf(
                            if (active) "常驻" else "未常驻",
                            if (state.monitorMode != InstallMonitorMode.DISABLED) "监听" else "未监听",
                            if (state.shizuku.ready) "处置就绪" else "处置未就绪",
                        ).joinToString(" · "),
                        style = MaterialTheme.typography.labelMedium,
                        color = if (active) cs.onPrimaryContainer else cs.onSurfaceVariant,
                    )
                }
            }
        }

        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { onNavigate("scan") }, modifier = Modifier.weight(1f)) {
                    Icon(GuardIcons.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("扫描")
                }
                FilledTonalButton(onClick = { onNavigate("events") }, modifier = Modifier.weight(1f)) {
                    Icon(GuardIcons.Receipt, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("事件")
                }
                FilledTonalButton(
                    onClick = { controller.openEmergencyPanel() },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(GuardIcons.Touch, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("应急")
                }
            }
        }

        item {
            Card(Modifier.fillMaxWidth()) {
                Column {
                    ListItem(
                        headlineContent = { Text("安装监听", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = { Text(monitorLabel(state.monitorMode)) },
                        leadingContent = { Icon(GuardIcons.Bolt, contentDescription = null) },
                        trailingContent = { Text(state.monitorMode.name, style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant) },
                    )
                    ListItem(
                        headlineContent = { Text("处置通道（Shizuku）", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = { Text(shizukuLabel(state.shizuku)) },
                        leadingContent = { Icon(GuardIcons.Devices, contentDescription = null) },
                        trailingContent = {
                            if (state.shizuku is ShizukuState.Running && !state.shizuku.ready) {
                                FilledTonalButton(onClick = { controller.requestShizukuPermission() }) { Text("授权") }
                            }
                        },
                    )
                }
            }
        }

        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatCard(value = "${stats?.blockedToday ?: 0}", label = "今日拦截", modifier = Modifier.weight(1f), icon = GuardIcons.Block)
                StatCard(value = "${stats?.quarantined ?: 0}", label = "隔离中", modifier = Modifier.weight(1f), icon = GuardIcons.Lock)
                StatCard(value = "${stats?.scannedTotal ?: 0}", label = "累计判定", modifier = Modifier.weight(1f), icon = GuardIcons.History)
            }
        }

        item {
            val tone = when (state.signatureFreshness) {
                SignatureFreshness.FRESH -> ThreatVerdict.CLEAN
                SignatureFreshness.STALE -> ThreatVerdict.UNKNOWN
                else -> ThreatVerdict.SUSPICIOUS
            }.tone()
            InfoCard(
                title = "本地特征库 · ${freshnessLabel(state.signatureFreshness)}",
                body = "已装载 ${state.signatureEntries} 条特征 · 规则包经 minisign 验签后生效（设置页导入）",
                icon = GuardIcons.Receipt,
                tone = VerdictTone(tone.container, tone.content, tone.icon),
            )
        }

        if (state.prefs.lastScanAt > 0L) {
            item {
                Text(
                    text = "上次全盘扫描：" + SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(state.prefs.lastScanAt)),
                    style = MaterialTheme.typography.labelMedium,
                    color = cs.onSurfaceVariant,
                )
            }
        }
    }
}

private fun monitorLabel(mode: InstallMonitorMode): String = when (mode) {
    InstallMonitorMode.SHIZUKU_SESSION -> "Shizuku 会话级监听：可主动拦截进行中的安装"
    InstallMonitorMode.BROADCAST_ONLY -> "广播级监听：安装完成后裁决并提示（不能回拦）"
    InstallMonitorMode.POLLING_DUMPSYS -> "轮询降级：按 dumpsys 周期复查"
    InstallMonitorMode.DISABLED -> "未开启"
}

private fun shizukuLabel(state: ShizukuState): String = when (state) {
    is ShizukuState.NotRunning -> "Shizuku 未运行 —— 处置动作不可用，仅提示"
    is ShizukuState.Running -> if (state.authorized) "已授权（adb shell 上下文）" else "运行中，但未授权本插件"
}

private fun freshnessLabel(f: SignatureFreshness): String = when (f) {
    SignatureFreshness.FRESH -> "新鲜"
    SignatureFreshness.STALE -> "偏旧"
    SignatureFreshness.EXPIRED -> "已过期"
    SignatureFreshness.UNKNOWN -> "未更新"
}
