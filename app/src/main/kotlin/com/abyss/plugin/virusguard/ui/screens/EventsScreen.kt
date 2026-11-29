package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventRecord
import com.abyss.plugin.virusguard.data.QuarantineRecord
import com.abyss.plugin.virusguard.ui.components.AnimatedCount
import com.abyss.plugin.virusguard.ui.components.EmptyState
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.components.SectionHeader
import com.abyss.plugin.virusguard.ui.components.StatusPill
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinationKeys
import com.abyss.plugin.virusguard.ui.glass.glassChip
import com.abyss.plugin.virusguard.ui.state.EventFilter
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/**
 * 拦截记录 + 隔离保险库（Task 3-b）。
 *
 * 上半页是台账：四格计数 → 过滤胶囊 → 事件卡片列表（每张卡按处置状态给出
 * 可执行动作：隔离 / 放行并信任 / 恢复 / 忽略）；下半页是隔离保险库。
 * 处置语义全部来自 ViewModel / 仓库：本页没有任何「卸载」入口（N-VIR-006）。
 */
@Composable
fun EventsScreen(actions: ShieldActions, onNavigate: (String) -> Unit) {
    val ui by actions.ui.collectAsStateWithLifecycle()
    val counts = EventAction.entries.associateWith { action -> ui.events.count { it.action == action } }

    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        SectionHeader(
            overline = "Interception log",
            title = "拦截记录",
            trailing = { StatusPill(text = "${ui.events.size} 条", tone = PillTone.ZINC) },
        )
        Spacer(Modifier.height(12.dp))
        StatsBand(counts = counts)
        Spacer(Modifier.height(12.dp))
        FilterChips(
            selected = ui.eventFilter,
            counts = counts,
            total = ui.events.size,
            onSelect = actions::setEventFilter,
        )
        Spacer(Modifier.height(12.dp))

        val events = ui.filteredEvents
        if (events.isEmpty()) {
            GlassCard(modifier = Modifier.fillMaxWidth()) {
                EmptyState(
                    icon = Icons.Filled.BugReport,
                    title = "该分类下暂无记录",
                    message = "安装拦截、扫描判定与人工处置都会记入台账",
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(
                    onClick = { onNavigate(ShieldDestinationKeys.SCAN) },
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                ) { Text("去扫描一个目标") }
            }
        } else {
            // 根布局是 verticalScroll：LazyColumn 必须有界高度，交给内容自适应（上限 560dp）
            LazyColumn(
                modifier = Modifier.heightIn(max = 560.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(items = events, key = { it.id }) { event ->
                    EventCard(
                        event = event,
                        quarantine = ui.quarantine,
                        actions = actions,
                        modifier = Modifier.animateItem(),
                    )
                }
            }
        }

        Spacer(Modifier.height(24.dp))
        SectionHeader(
            overline = "Quarantine vault",
            title = "隔离保险库",
            trailing = { StatusPill(text = "${ui.quarantine.size} 项", tone = PillTone.AMBER) },
        )
        Spacer(Modifier.height(12.dp))
        if (ui.quarantine.isEmpty()) {
            GlassCard(modifier = Modifier.fillMaxWidth()) {
                EmptyState(
                    icon = Icons.Filled.Archive,
                    title = "隔离区为空",
                    message = "隔离采用组件冻结而非卸载，可随时恢复",
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ui.quarantine.forEach { record ->
                    QuarantineCard(record = record, onRestore = { actions.restoreQuarantine(record.id) })
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = "处置纪律：任何操作都不会卸载应用；恢复不等于信任，长期信任请在白名单中添加。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/* ── 统计带 ──────────────────────────────────────────────────────────────── */

/** 四格紧凑计数：拦截 / 隔离 / 待处理 / 放行（按当前台账实时统计）。 */
@Composable
private fun StatsBand(counts: Map<EventAction, Int>) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        CompactStat(label = "拦截", value = counts[EventAction.BLOCKED] ?: 0, accent = ShieldTokens.red, modifier = Modifier.weight(1f))
        CompactStat(label = "隔离", value = counts[EventAction.QUARANTINED] ?: 0, accent = ShieldTokens.amber, modifier = Modifier.weight(1f))
        CompactStat(label = "待处理", value = counts[EventAction.PENDING] ?: 0, accent = ShieldTokens.zinc, modifier = Modifier.weight(1f))
        CompactStat(label = "放行", value = counts[EventAction.ALLOWED] ?: 0, accent = ShieldTokens.emerald, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun CompactStat(label: String, value: Int, accent: Color, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.medium)
            .padding(horizontal = 10.dp, vertical = 12.dp),
    ) {
        AnimatedCount(target = value, style = MaterialTheme.typography.titleLarge, color = accent)
        Spacer(Modifier.height(2.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
    }
}

/* ── 过滤胶囊 ────────────────────────────────────────────────────────────── */

/** 过滤胶囊行（可横向滚动）：全部 / 已拦截 / 已隔离 / 待处理 / 已放行，括号内为计数。 */
@Composable
private fun FilterChips(selected: EventFilter, counts: Map<EventAction, Int>, total: Int, onSelect: (EventFilter) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        EventFilter.entries.forEach { filter ->
            val count = if (filter == EventFilter.ALL) total else counts[filter.action] ?: 0
            FilterPill(
                label = filter.label,
                count = count,
                selected = filter == selected,
                onClick = { onSelect(filter) },
            )
        }
    }
}

/** 单个过滤胶囊：选中 = primaryContainer 底 + primary 描边；M3 Surface(onClick) 自带 48dp 触控目标。 */
@Composable
private fun FilterPill(label: String, count: Int, selected: Boolean, onClick: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val content = if (selected) scheme.onPrimaryContainer else scheme.onSurfaceVariant
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(50),
        color = if (selected) scheme.primaryContainer else scheme.surfaceContainerHigh,
        contentColor = content,
        border = if (selected) BorderStroke(1.dp, scheme.primary) else null,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(text = label, style = MaterialTheme.typography.labelLarge, color = content)
            Text(
                text = count.toString(),
                style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                color = content.copy(alpha = 0.72f),
            )
        }
    }
}

/** 过滤器 → 对应处置状态（ALL 不对应任何单一状态，调用方单独处理计数）。 */
private val EventFilter.action: EventAction?
    get() = when (this) {
        EventFilter.ALL -> null
        EventFilter.BLOCKED -> EventAction.BLOCKED
        EventFilter.QUARANTINED -> EventAction.QUARANTINED
        EventFilter.PENDING -> EventAction.PENDING
        EventFilter.ALLOWED -> EventAction.ALLOWED
    }

/* ── 台账卡片 ────────────────────────────────────────────────────────────── */

/** 事件卡片：图标 + 标题 / 目标 / 详情 / 时间 + 忽略按钮 + 标签行 + 按状态给出的动作按钮。 */
@Composable
private fun EventCard(event: EventRecord, quarantine: List<QuarantineRecord>, actions: ShieldActions, modifier: Modifier = Modifier) {
    val visual = event.action.visual()
    val scheme = MaterialTheme.colorScheme
    GlassCard(modifier = modifier.fillMaxWidth(), contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.Top) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .background(visual.color.copy(alpha = 0.16f), shape = CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = visual.icon,
                    contentDescription = visual.label,
                    tint = visual.color,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = event.title,
                    style = MaterialTheme.typography.titleSmall,
                    color = scheme.onSurface,
                )
                Text(
                    text = event.target,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = scheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = event.detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = formatTime(event.createdAt),
                    style = MaterialTheme.typography.labelSmall,
                    color = scheme.onSurfaceVariant,
                )
            }
            IconButton(onClick = { actions.dismissEvent(event.id) }) {
                Icon(
                    imageVector = Icons.Filled.Close,
                    contentDescription = "忽略此记录",
                    tint = scheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatusPill(text = event.severity.labelZh(), tone = event.severity.pillTone())
            StatusPill(text = visual.label, tone = event.action.pillTone())
            Text(
                text = event.family ?: "未归因",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                color = scheme.onSurfaceVariant,
                modifier = Modifier
                    .glassChip()
                    .padding(horizontal = 10.dp, vertical = 5.dp),
            )
        }
        EventActionButtons(event = event, quarantine = quarantine, actions = actions)
    }
}

/** 按处置状态给出动作：待处理 → 隔离 / 放行并信任；已拦截 → 放行并信任；已隔离 → 恢复；已放行 → 无。 */
@Composable
private fun EventActionButtons(event: EventRecord, quarantine: List<QuarantineRecord>, actions: ShieldActions) {
    val buttons: List<Pair<String, () -> Unit>> = when (event.action) {
        EventAction.PENDING -> listOf(
            "隔离" to { actions.quarantineEvent(event.id) },
            "放行并信任" to { actions.allowAndTrust(event.id) },
        )
        EventAction.BLOCKED -> listOf(
            "放行并信任" to { actions.allowAndTrust(event.id) },
        )
        EventAction.QUARANTINED -> listOf(
            "恢复" to {
                val record = quarantine.firstOrNull { it.packageName == event.target }
                if (record != null) actions.restoreQuarantine(record.id) else actions.allowAndTrust(event.id)
            },
        )
        EventAction.ALLOWED -> emptyList()
    }
    if (buttons.isEmpty()) return
    Spacer(Modifier.height(12.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        // 多个动作等分宽度；单个动作保持内容宽度，不拉成整行
        val stretch = buttons.size > 1
        buttons.forEachIndexed { index, (label, onClick) ->
            val buttonModifier = if (stretch) Modifier.weight(1f) else Modifier
            if (index == 0 && event.action == EventAction.PENDING) {
                Button(onClick = onClick, modifier = buttonModifier) { Text(label) }
            } else {
                OutlinedButton(onClick = onClick, modifier = buttonModifier) { Text(label) }
            }
        }
    }
}

/* ── 隔离保险库 ──────────────────────────────────────────────────────────── */

/** 隔离记录卡：包名 / 家族 / 冻结时间 + 置信度 / 隔离方式 + 「恢复并解除」。 */
@Composable
private fun QuarantineCard(record: QuarantineRecord, onRestore: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    GlassCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .background(ShieldTokens.amber.copy(alpha = 0.16f), shape = CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Filled.Archive,
                    contentDescription = null,
                    tint = ShieldTokens.amber,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = record.packageName,
                    style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace),
                    color = scheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "家族 ${record.family ?: "未归因"} · 冻结于 ${formatTime(record.frozenAt)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            if (record.confidence > 0) {
                StatusPill(text = "置信度 ${record.confidence}%", tone = confidenceTone(record.confidence))
            } else {
                // 人工隔离（台账卡片上的「隔离」）没有引擎评分，如实标注而不是显示 0%
                StatusPill(text = "人工隔离", tone = PillTone.ZINC)
            }
            if (record.fusedScore > 0) {
                Text(
                    text = "融合分 ${record.fusedScore}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = scheme.onSurfaceVariant,
                    modifier = Modifier
                        .glassChip()
                        .padding(horizontal = 10.dp, vertical = 5.dp),
                )
            }
            StatusPill(text = record.method.labelZh(), tone = PillTone.ZINC)
        }
        Spacer(Modifier.height(12.dp))
        Row {
            OutlinedButton(onClick = onRestore) { Text("恢复并解除") }
        }
    }
}

/** 置信度 → 胶囊色调（≥ 75 玫红 / ≥ 40 琥珀 / 其余锌灰）。 */
private fun confidenceTone(confidence: Int): PillTone = when {
    confidence >= 75 -> PillTone.RED
    confidence >= 40 -> PillTone.AMBER
    else -> PillTone.ZINC
}
