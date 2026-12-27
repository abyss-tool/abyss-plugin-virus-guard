package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.engine.Severity
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.ui.Finding
import com.abyss.plugin.virusguard.ui.GuardController
import com.abyss.plugin.virusguard.ui.GuardUiState
import com.abyss.plugin.virusguard.ui.components.EngineScoreRow
import com.abyss.plugin.virusguard.ui.components.GuardIcons
import com.abyss.plugin.virusguard.ui.components.ScoreBar
import com.abyss.plugin.virusguard.ui.components.VerdictBadge
import com.abyss.plugin.virusguard.ui.components.tone

/**
 * 扫描页：触发按钮 → 进度（M3 Linear/Circular + AnimatedVisibility）→ 命中卡片（ElevatedCard）
 * → 点开详情（M3 ModalBottomSheet：融合分 / 引擎评分 / 宿主管线理由 / 处置动作）。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanScreen(state: GuardUiState, controller: GuardController) {
    val scan = state.scan
    var detail by remember { mutableStateOf<Finding?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(20.dp)) {
                    Text("全盘扫描", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "逐个读取第三方 APK 的 SHA-256、签名证书、权限清单与静态特征，跑 Gen-20 十引擎与特征库管线并联裁决",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(16.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Button(onClick = { if (scan.running) controller.cancelScan() else controller.startScan() }, enabled = !scan.running || !scan.cancelled) {
                            if (scan.running) {
                                if (scan.cancelled) {
                                    Text("正在停止…")
                                } else {
                                    Text("停止扫描")
                                }
                            } else {
                                Icon(GuardIcons.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("开始扫描")
                            }
                        }
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = if (scan.total > 0) "${scan.scanned} / ${scan.total}" else if (scan.scannedTotal > 0) "已扫 ${scan.scannedTotal} 个应用" else "尚未扫描",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    AnimatedVisibility(visible = scan.running, enter = fadeIn(), exit = fadeOut()) {
                        Column {
                            Spacer(Modifier.height(12.dp))
                            LinearProgressIndicator(
                                progress = { if (scan.total > 0) scan.scanned / scan.total.toFloat() else 0f },
                                modifier = Modifier.fillMaxWidth().height(8.dp),
                            )
                            Spacer(Modifier.height(6.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = scan.current.ifBlank { "准备中…" },
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }

        if (!scan.running && scan.findings.isEmpty() && scan.scannedTotal > 0) {
            item {
                Text(
                    "扫描完成：${scan.scannedTotal} 个应用未见风险信号",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 8.dp),
                )
            }
        }

        items(scan.findings, key = { it.packageName }) { finding ->
            ElevatedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { detail = finding },
            ) {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(finding.appLabel, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(finding.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Spacer(Modifier.width(8.dp))
                        VerdictBadge(finding.verdict)
                    }
                    Spacer(Modifier.height(10.dp))
                    ScoreBar(score = finding.report.fusedScore, label = "融合风险分")
                    Spacer(Modifier.height(8.dp))
                    val top = finding.report.signals.filter { it.severity != Severity.CLEAN }.take(2)
                    top.forEach { s ->
                        Text("· ${s.message}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    if (top.isEmpty()) {
                        Text("权限画像：${finding.riskLabel}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = { controller.forceStop(finding.packageName) }) { Text("强制停止") }
                        FilledTonalButton(onClick = { controller.purge(finding.packageName) }) { Text("卸载并清理") }
                        Spacer(Modifier.weight(1f))
                        if (finding.whitelisted) {
                            TextButton(onClick = { controller.untrustPackage(finding.packageName) }) { Text("移出白名单") }
                        } else {
                            TextButton(onClick = { controller.trustPackage(finding.packageName, finding.report.sha256.takeIf { it.isNotBlank() }) }) { Text("加入白名单") }
                        }
                    }
                }
            }
        }
    }

    detail?.let { finding ->
        ModalBottomSheet(onDismissRequest = { detail = null }) {
            FindingDetail(finding, state, controller)
        }
    }
}

@Composable
private fun FindingDetail(finding: Finding, state: GuardUiState, controller: GuardController) {
    val cs = MaterialTheme.colorScheme
    val tone = finding.verdict.tone()
    LazyColumn(contentPadding = PaddingValues(start = 24.dp, end = 24.dp, bottom = 32.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(tone.icon, contentDescription = null, tint = tone.content, modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(finding.appLabel, style = MaterialTheme.typography.titleLarge)
                    Text(finding.packageName, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                }
                VerdictBadge(finding.verdict)
            }
        }
        item {
            Text(
                "置信度 ${finding.report.confidence}% · 家族 ${finding.report.family ?: "未归因"} · SHA-256 ${finding.sha256.take(12)}…",
                style = MaterialTheme.typography.bodySmall,
                color = cs.onSurfaceVariant,
            )
        }
        item { ScoreBar(score = finding.report.fusedScore, label = "融合风险分") }
        if (finding.hostReasons.isNotEmpty()) {
            item {
                Column {
                    Text("宿主管线（特征库 / 黑名单 / 本地规则 / 云查）", style = MaterialTheme.typography.titleSmall, color = cs.primary)
                    finding.hostReasons.forEach { Text("· $it", style = MaterialTheme.typography.bodySmall) }
                }
            }
        }
        item { Text("引擎评分", style = MaterialTheme.typography.titleSmall, color = cs.primary) }
        items(finding.report.engines.sortedByDescending { it.score }, key = { it.key }) { e -> EngineScoreRow(e) }
        item {
            Text("判定理由链", style = MaterialTheme.typography.titleSmall, color = cs.primary)
        }
        items(finding.report.signals, key = { it.source + it.message }) { s ->
            Text(
                "· [${s.severity.name}] ${s.message}",
                style = MaterialTheme.typography.bodySmall,
                color = if (s.severity == Severity.MALICIOUS) cs.error else cs.onSurfaceVariant,
            )
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { controller.forceStop(finding.packageName) }) { Text("强制停止") }
                FilledTonalButton(onClick = { controller.purge(finding.packageName) }) { Text("卸载并清理") }
                TextButton(onClick = { controller.allowHash(finding.report.sha256) }, enabled = finding.sha256.length == 64) { Text("哈希加白") }
            }
        }
        if (!state.shizuku.ready) {
            item {
                Text("处置需要 Shizuku 授权（adb shell 上下文）；未授权时只能提示，不能强停 / 卸载。", style = MaterialTheme.typography.bodySmall, color = cs.error)
            }
        }
    }
}
