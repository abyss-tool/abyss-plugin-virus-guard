package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Insights
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.abyss.plugin.virusguard.data.EventRecord
import com.abyss.plugin.virusguard.data.ShieldStats
import com.abyss.plugin.virusguard.ui.components.AnimatedCount
import com.abyss.plugin.virusguard.ui.components.AnimatedProgressRing
import com.abyss.plugin.virusguard.ui.components.EmptyState
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.components.SectionHeader
import com.abyss.plugin.virusguard.ui.components.StatusPill
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinationKeys
import com.abyss.plugin.virusguard.ui.state.FullScanState
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/**
 * 防护总览（默认首页，Task 3-b）。
 *
 * 自上而下：威胁压力表 Hero → 四格实时计数 → 快捷动作（立即扫描 / 全盘体检）
 * → 全盘体检进度 → 防护模块开关矩阵 → 最近事件。
 * 页面只读 [ShieldActions.ui]，所有写操作都走 actions（不自造处置规则）。
 */
@Composable
fun DashboardScreen(actions: ShieldActions, onNavigate: (String) -> Unit) {
    val ui by actions.ui.collectAsStateWithLifecycle()

    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        SectionHeader(overline = "Live shield", title = "防护总览")
        Spacer(Modifier.height(16.dp))
        ThreatGaugeCard(stats = ui.stats, levelLabel = ui.settings.protectionLevel.label, engineCount = ui.engineCount)
        Spacer(Modifier.height(16.dp))
        StatsGrid(stats = ui.stats)
        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            QuickAction(
                icon = Icons.Filled.Radar,
                title = "立即扫描",
                subtitle = "APK / 文件 / 网址",
                onClick = { onNavigate(ShieldDestinationKeys.SCAN) },
                modifier = Modifier.weight(1f),
            )
            if (ui.fullScan.running) {
                FullScanRunningTile(fullScan = ui.fullScan, onCancel = actions::cancelFullScan, modifier = Modifier.weight(1f))
            } else {
                QuickAction(
                    icon = Icons.Filled.Insights,
                    title = "全盘体检",
                    subtitle = "已装应用逐一过管线",
                    onClick = { actions.fullScan(includeSystem = false) },
                    modifier = Modifier.weight(1f),
                )
            }
        }
        if (ui.fullScan.total > 0) {
            Spacer(Modifier.height(12.dp))
            FullScanCard(fullScan = ui.fullScan)
        }
        Spacer(Modifier.height(20.dp))
        val enabledModules = listOf(
            ui.settings.scanOnInstall,
            ui.settings.behaviorMonitor,
            ui.settings.cloudIntel,
            ui.settings.webProtection,
        ).count { it }
        SectionHeader(
            overline = "Modules",
            title = "防护模块",
            trailing = { StatusPill(text = "$enabledModules/4 开启", tone = PillTone.EMERALD) },
        )
        Spacer(Modifier.height(12.dp))
        ModuleMatrix(actions = actions)
        Spacer(Modifier.height(20.dp))
        SectionHeader(
            overline = "Recent",
            title = "最近事件",
            trailing = {
                TextButton(onClick = { onNavigate(ShieldDestinationKeys.EVENTS) }) { Text("查看全部") }
            },
        )
        Spacer(Modifier.height(12.dp))
        RecentEvents(events = ui.events.take(3), onOpen = { onNavigate(ShieldDestinationKeys.EVENTS) })
    }
}

/* ── 威胁压力表 ──────────────────────────────────────────────────────────── */

/** 压力表三元组：环形进度 / 强调色 / 环下文案。 */
private data class Gauge(val progress: Float, val color: Color, val label: String)

/**
 * 威胁压力 = 待处理 + 隔离中 + 今日拦截。
 * 0 项 → 祖母绿 22%；1..3 项 → 琥珀 58%；≥ 4 项 → 玫红 88%。
 */
private fun threatGauge(pressure: Int): Gauge = when {
    pressure <= 0 -> Gauge(0.22f, ShieldTokens.emerald, "无待办威胁")
    pressure <= 3 -> Gauge(0.58f, ShieldTokens.amber, "$pressure 项需要关注")
    else -> Gauge(0.88f, ShieldTokens.red, "$pressure 项威胁待处置")
}

/** Hero：左侧压力环，右侧档位 / 引擎胶囊 + 主张 + fail-closed 说明。 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ThreatGaugeCard(stats: ShieldStats, levelLabel: String, engineCount: Int) {
    val gauge = threatGauge(stats.pending + stats.quarantined + stats.blockedToday)
    GlassCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(24.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                AnimatedProgressRing(
                    progress = gauge.progress,
                    color = gauge.color,
                    modifier = Modifier.size(148.dp),
                    stroke = 12.dp,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Shield,
                        contentDescription = null,
                        tint = gauge.color,
                        modifier = Modifier.size(44.dp),
                    )
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    text = gauge.label,
                    style = MaterialTheme.typography.labelMedium,
                    color = gauge.color,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.width(148.dp),
                )
            }
            Spacer(Modifier.width(18.dp))
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    StatusPill(text = "${levelLabel}防护", tone = PillTone.EMERALD)
                    StatusPill(text = "Gen-20 · $engineCount 引擎", tone = PillTone.TEAL)
                }
                Text(
                    text = "除 Root 外，全谱系病毒拦截",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = "十引擎置信度加权融合 · fail-closed：任何引擎无输入或异常都不会静默放行。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/* ── 实时计数 ────────────────────────────────────────────────────────────── */

/** 2×2 计数瓦片：今日拦截 / 累计扫描 / 隔离中 / 待处理（数值滚动动画）。 */
@Composable
private fun StatsGrid(stats: ShieldStats) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            MetricTile(label = "今日拦截", value = stats.blockedToday, accent = ShieldTokens.red, modifier = Modifier.weight(1f))
            MetricTile(label = "累计扫描", value = stats.scannedTotal, accent = ShieldTokens.emerald, modifier = Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            MetricTile(label = "隔离中", value = stats.quarantined, accent = ShieldTokens.amber, modifier = Modifier.weight(1f))
            MetricTile(label = "待处理", value = stats.pending, accent = ShieldTokens.zinc, modifier = Modifier.weight(1f))
        }
    }
}

/** 单个计数瓦片：强调色圆点 + 标签 + 滚动数值。 */
@Composable
private fun MetricTile(label: String, value: Int, accent: Color, modifier: Modifier = Modifier) {
    GlassCard(modifier = modifier, contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(8.dp).background(accent, shape = CircleShape))
            Spacer(Modifier.width(8.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(8.dp))
        AnimatedCount(target = value, style = MaterialTheme.typography.headlineMedium, color = accent)
    }
}

/* ── 快捷动作 ────────────────────────────────────────────────────────────── */

/** 半宽快捷动作卡：图标 + 标题 + 一行说明，整卡可点。 */
@Composable
private fun QuickAction(icon: ImageVector, title: String, subtitle: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    GlassCard(modifier = modifier, onClick = onClick, contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** 体检进行中的占位瓦片：不可再点（灰显），显示进度并提供「取消」。 */
@Composable
private fun FullScanRunningTile(fullScan: FullScanState, onCancel: () -> Unit, modifier: Modifier = Modifier) {
    GlassCard(modifier = modifier, contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Filled.Insights,
                contentDescription = null,
                tint = ShieldTokens.amber,
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text = "体检中 ${fullScan.done}/${fullScan.total}",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.72f),
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = "正在体检：${fullScan.current}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        TextButton(onClick = onCancel) { Text("取消") }
    }
}

/** 全盘体检进度卡：仅在有过一次体检（total > 0）时出现。 */
@Composable
private fun FullScanCard(fullScan: FullScanState) {
    val scheme = MaterialTheme.colorScheme
    val progress = fullScan.done.toFloat() / fullScan.total.coerceAtLeast(1)
    val color = if (fullScan.running) ShieldTokens.amber else ShieldTokens.emerald
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = fullScanStatusText(fullScan),
                style = MaterialTheme.typography.titleSmall,
                color = scheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(12.dp))
            when {
                fullScan.running -> StatusPill(text = "${fullScan.done}/${fullScan.total}", tone = PillTone.AMBER)
                fullScan.done >= fullScan.total -> StatusPill(text = "已完成", tone = PillTone.EMERALD)
                else -> StatusPill(text = "已中止", tone = PillTone.ZINC)
            }
        }
        Spacer(Modifier.height(10.dp))
        LinearProgressIndicator(
            progress = { progress.coerceIn(0f, 1f) },
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp),
            color = color,
            trackColor = scheme.surfaceContainerHighest,
            strokeCap = StrokeCap.Round,
        )
        val completedAt = fullScan.lastCompletedAt
        if (!fullScan.running && completedAt != null) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = "完成于 ${formatTime(completedAt)} · 已体检 ${fullScan.total} 个应用",
                style = MaterialTheme.typography.labelSmall,
                color = scheme.onSurfaceVariant,
            )
        }
    }
}

/** 体检状态文案：进行中 → 当前应用；已做完 → 发现项；中途停止 → 已完成进度。 */
private fun fullScanStatusText(fullScan: FullScanState): String = when {
    fullScan.running -> "正在体检：${fullScan.current}"
    fullScan.done >= fullScan.total -> "上次体检完成 · 发现 ${fullScan.findings.size} 项需要关注"
    else -> "体检已中止 · 已完成 ${fullScan.done}/${fullScan.total} · 发现 ${fullScan.findings.size} 项需要关注"
}

/* ── 防护模块矩阵 ────────────────────────────────────────────────────────── */

/**
 * 四个防护模块的开关矩阵（同一张卡内逐行排列）。
 * 开关一律经 [ShieldActions.updateSettings] 落盘，刷新由 ViewModel 统一完成。
 */
@Composable
private fun ModuleMatrix(actions: ShieldActions) {
    val ui by actions.ui.collectAsStateWithLifecycle()
    val settings = ui.settings
    GlassCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 20.dp, vertical = 6.dp)) {
        ModuleRow(
            icon = Icons.Filled.GppGood,
            title = "安装防护",
            desc = "新装应用先过管线再放行：恶意安装会话实时阻断",
            checked = settings.scanOnInstall,
            onToggle = { v -> actions.updateSettings { it.copy(scanOnInstall = v) } },
        )
        InsetDivider()
        ModuleRow(
            icon = Icons.Filled.Insights,
            title = "行为画像",
            desc = "行为原语覆盖已知滥用序列才定性，单点阈值不算",
            checked = settings.behaviorMonitor,
            onToggle = { v -> actions.updateSettings { it.copy(behaviorMonitor = v) } },
        )
        InsetDivider()
        ModuleRow(
            icon = Icons.Filled.Cloud,
            title = "云情报（只传哈希）",
            desc = "只上传 SHA-256；令牌桶限流 + 熔断器，默认关闭",
            checked = settings.cloudIntel,
            onToggle = { v -> actions.updateSettings { it.copy(cloudIntel = v) } },
        )
        InsetDivider()
        ModuleRow(
            icon = Icons.Filled.Public,
            title = "网页防护",
            desc = "URL 词法特征离线判定，不发起任何网络请求",
            checked = settings.webProtection,
            onToggle = { v -> actions.updateSettings { it.copy(webProtection = v) } },
        )
    }
}

/** 单行模块：圆形图标底 + 名称 / 说明 + 开关（Switch 自带 48dp 触控目标）。 */
@Composable
private fun ModuleRow(icon: ImageVector, title: String, desc: String, checked: Boolean, onToggle: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .background(MaterialTheme.colorScheme.primaryContainer, shape = CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = desc,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = onToggle)
    }
}

/** 行内分隔线：左侧缩进 48dp（与图标列对齐），弱化对比。 */
@Composable
private fun InsetDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = 48.dp),
        thickness = 1.dp,
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
    )
}

/* ── 最近事件 ────────────────────────────────────────────────────────────── */

/** 最近三条事件（整卡可点 → 拦截记录页）；无事件时显示空态。 */
@Composable
private fun RecentEvents(events: List<EventRecord>, onOpen: () -> Unit) {
    if (events.isEmpty()) {
        GlassCard(modifier = Modifier.fillMaxWidth()) {
            EmptyState(
                icon = Icons.Filled.Shield,
                title = "暂无事件",
                message = "安装或扫描产生的判定会出现在这里",
                modifier = Modifier.fillMaxWidth(),
            )
        }
        return
    }
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        onClick = onOpen,
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
    ) {
        events.forEachIndexed { index, event ->
            if (index > 0) InsetDivider()
            RecentEventRow(event = event)
        }
    }
}

/** 最近事件单行：处置图标（按状态着色）+ 标题 / 目标 + 时间。 */
@Composable
private fun RecentEventRow(event: EventRecord) {
    val visual = event.action.visual()
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .background(visual.color.copy(alpha = 0.16f), shape = CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = visual.icon,
                contentDescription = visual.label,
                tint = visual.color,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = event.title,
                style = MaterialTheme.typography.titleSmall,
                color = scheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = event.target,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                color = scheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(12.dp))
        Text(
            text = formatTime(event.createdAt),
            style = MaterialTheme.typography.labelSmall,
            color = scheme.onSurfaceVariant,
        )
    }
}
