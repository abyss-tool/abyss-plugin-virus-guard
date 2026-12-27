package com.abyss.plugin.virusguard.ui.overlay

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.ui.components.GuardIcons
import com.abyss.plugin.virusguard.ui.components.VerdictBadge
import kotlinx.coroutines.flow.MutableStateFlow

/** 应急面板的候选应用（快速裁决：不读 APK 摘要，毫秒级）。 */
data class Candidate(
    val packageName: String,
    val appLabel: String,
    val verdict: ThreatVerdict,
    val score: Int,
    val riskLabel: String,
    val whitelisted: Boolean,
)

/** 面板状态（服务持有，Compose 经 collectAsState 订阅）。 */
class OverlayState {
    val candidates = MutableStateFlow<List<Candidate>>(emptyList())
    val loading = MutableStateFlow(true)
    val busy = MutableStateFlow(false)
    val shizukuReady = MutableStateFlow(false)
    val status = MutableStateFlow<String?>(null)
}

/**
 * 应急拦截面板（Material 3）：
 *  - 容器：M3 `Surface`（extraLarge 形状 · surfaceContainerHigh · tonal elevation）居中于半透明
 *    scrim 之上 —— 与 M3 对话框同一视觉语义（「需要立即处理的决策」）；
 *  - 列表：`ListItem` × 候选应用，尾部 `VerdictBadge` + 应急画像；高威胁候选排前；
 *  - 危险动作二次确认：`AlertDialog`（卸载不可逆，人工确认双轨）；
 *  - 动效：`AnimatedVisibility`（进度条）/ `AnimatedContent`（状态文案）。
 */
@Composable
fun OverlayPanel(
    state: OverlayState,
    onForceStop: (String) -> Unit,
    onPurge: (String) -> Unit,
    onForceStopAll: () -> Unit,
    onAuthorize: () -> Unit,
    onDismiss: () -> Unit,
) {
    val candidates by state.candidates.collectAsState()
    val loading by state.loading.collectAsState()
    val busy by state.busy.collectAsState()
    val shizukuReady by state.shizukuReady.collectAsState()
    val status by state.status.collectAsState()
    var confirmPurge by remember { mutableStateOf<Candidate?>(null) }

    val scrim = MaterialTheme.colorScheme.scrim
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(scrim.copy(alpha = 0.6f))
            .clickable(interactionSource = interaction, indication = null, onClick = onDismiss),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 6.dp,
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp)
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { /* 吞掉点击，避免穿透到 scrim 关闭 */ },
        ) {
            Column(Modifier.padding(24.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(GuardIcons.ShieldWarning, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(28.dp))
                    Spacer(Modifier.width(10.dp))
                    Text("病毒拦截 · 应急面板", style = MaterialTheme.typography.headlineSmall)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "已由连击音量键唤出。候选按威胁排序，点「强制停止」立即掐断进程；「卸载并清理」需再确认一次。点「取消」不做任何处置。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (!shizukuReady) {
                    Spacer(Modifier.height(10.dp))
                    ListItem(
                        headlineContent = { Text("处置通道未就绪", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = { Text("Shizuku 未运行或未授权本插件 —— 当前只能提示，不能强停 / 卸载", style = MaterialTheme.typography.bodySmall) },
                        leadingContent = { Icon(GuardIcons.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
                        trailingContent = { FilledTonalButton(onClick = onAuthorize) { Text("去授权") } },
                    )
                }
                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                AnimatedVisibility(visible = loading || busy, enter = fadeIn(), exit = fadeOut()) {
                    LinearProgressIndicator(Modifier.fillMaxWidth().padding(vertical = 8.dp))
                }
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp),
                    contentPadding = PaddingValues(vertical = 4.dp),
                ) {
                    if (!loading && candidates.isEmpty()) {
                        item { Text("未发现近期安装的第三方应用。", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(vertical = 12.dp)) }
                    }
                    items(candidates, key = { it.packageName }) { c ->
                        ListItem(
                            headlineContent = {
                                Text(c.appLabel, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            },
                            supportingContent = {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(c.packageName, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                                    Text("· 应急画像 ${c.riskLabel}", style = MaterialTheme.typography.labelSmall)
                                }
                            },
                            leadingContent = { VerdictBadge(c.verdict, compact = true) },
                            trailingContent = {
                                Row {
                                    if (c.whitelisted) {
                                        Text("白名单", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(8.dp))
                                    } else {
                                        TextButton(onClick = { onForceStop(c.packageName) }, enabled = shizukuReady && !busy) { Text("强停") }
                                        TextButton(onClick = { confirmPurge = c }, enabled = shizukuReady && !busy) { Text("卸载") }
                                    }
                                }
                            },
                        )
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                AnimatedContent(targetState = status, label = "overlay-status") { s ->
                    if (s != null) {
                        Text(s, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 8.dp), maxLines = 2, overflow = TextOverflow.Ellipsis)
                    } else {
                        Spacer(Modifier.height(0.dp))
                    }
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    if (busy) {
                        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                    }
                    Spacer(Modifier.weight(1f))
                    TextButton(onClick = onDismiss) { Text("取消") }
                    FilledTonalButton(onClick = onForceStopAll, enabled = shizukuReady && !busy && candidates.isNotEmpty()) { Text("全部强停") }
                }
            }
        }
    }

    confirmPurge?.let { c ->
        AlertDialog(
            onDismissRequest = { confirmPurge = null },
            icon = { Icon(GuardIcons.Warning, contentDescription = null) },
            title = { Text("卸载并清理 ${c.appLabel}？") },
            text = { Text("将执行：强制停止 → 停用 → 卸载（双域兜底）→ 清数据。此操作不可撤销（数据一并清除）。") },
            confirmButton = { TextButton(onClick = { onPurge(c.packageName); confirmPurge = null }) { Text("卸载并清理") } },
            dismissButton = { TextButton(onClick = { confirmPurge = null }) { Text("取消") } },
        )
    }
}
