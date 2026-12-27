package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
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
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventRecord
import com.abyss.plugin.virusguard.data.QuarantineRecord
import com.abyss.plugin.virusguard.ui.GuardController
import com.abyss.plugin.virusguard.ui.GuardUiState
import com.abyss.plugin.virusguard.ui.components.GuardIcons
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 事件页：FilterChip 过滤（M3 芯片族）→ 事件 ListItem → 隔离区（ElevatedCard + 恢复）。
 */
@Composable
fun EventsScreen(state: GuardUiState, controller: GuardController) {
    var filter by remember { mutableStateOf<EventAction?>(null) }
    val events = state.events.filter { filter == null || it.action == filter }
    val fmt = remember { SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                FilterChip(selected = filter == null, onClick = { filter = null }, label = { Text("全部") })
                FilterChip(selected = filter == EventAction.BLOCKED, onClick = { filter = EventAction.BLOCKED }, label = { Text("已拦截") })
                FilterChip(selected = filter == EventAction.PENDING, onClick = { filter = EventAction.PENDING }, label = { Text("待处理") })
                FilterChip(selected = filter == EventAction.QUARANTINED, onClick = { filter = EventAction.QUARANTINED }, label = { Text("已隔离") })
            }
        }

        if (state.quarantine.isNotEmpty()) {
            item {
                ElevatedCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(GuardIcons.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.tertiary)
                            Text("  隔离中 ${state.quarantine.size} 项", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        }
                        state.quarantine.forEach { q ->
                            QuarantineRow(q, onRestore = { controller.restoreQuarantine(q.id) })
                        }
                    }
                }
            }
        }

        if (events.isEmpty()) {
            item {
                Text(
                    "暂无事件 —— 安装事件与扫描命中会记录在这里（只落本地，不外传）",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 16.dp),
                )
            }
        }

        items(events, key = { it.id }) { e ->
            EventRow(e, fmt, onDismiss = { controller.dismissEvent(e.id) })
        }
    }
}

@Composable
private fun EventRow(e: EventRecord, fmt: SimpleDateFormat, onDismiss: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val tint = when (e.severity) {
        com.abyss.plugin.virusguard.data.EventSeverity.CRITICAL -> cs.error
        com.abyss.plugin.virusguard.data.EventSeverity.WARNING -> cs.tertiary
        com.abyss.plugin.virusguard.data.EventSeverity.INFO -> cs.primary
    }
    Column {
        ListItem(
            headlineContent = { Text(e.title, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            supportingContent = { Text(e.detail, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis) },
            overlineContent = { Text("${fmt.format(Date(e.createdAt))} · ${e.target}", style = MaterialTheme.typography.labelSmall, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            leadingContent = { Icon(GuardIcons.Bug, contentDescription = null, tint = tint, modifier = Modifier.size(20.dp)) },
            trailingContent = { TextButton(onClick = onDismiss) { Text("忽略") } },
        )
        HorizontalDivider(color = cs.outlineVariant)
    }
}

@Composable
private fun QuarantineRow(q: QuarantineRecord, onRestore: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(q.packageName, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                "方式 ${q.method.name.lowercase()} · 融合分 ${q.fusedScore}" + (q.recoveryCode?.let { " · 恢复码 $it" } ?: ""),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        TextButton(onClick = onRestore) { Text("解除隔离") }
    }
}
