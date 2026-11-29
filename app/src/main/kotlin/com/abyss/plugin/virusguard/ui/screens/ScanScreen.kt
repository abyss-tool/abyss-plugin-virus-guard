package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Minimize
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.TextButton
import androidx.compose.material.icons.filled.RemoveCircleOutline
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.engine.DisposalAction
import com.abyss.plugin.virusguard.engine.Severity
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.ui.components.AnimatedProgressRing
import com.abyss.plugin.virusguard.ui.components.EmptyState
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.LinearScoreBar
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.components.SectionHeader
import com.abyss.plugin.virusguard.ui.components.StatusPill
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinationKeys
import com.abyss.plugin.virusguard.ui.state.ScanPhase
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.state.ShieldViewModel
import com.abyss.plugin.virusguard.ui.state.StageState
import com.abyss.plugin.virusguard.ui.state.StageStatus
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/* ─── 示例样本（一键填充，真实进入管线判定）────────────────────────────── */
private data class Sample(val label: String, val target: String, val kind: TargetKind)

private val SAMPLES = listOf(
    Sample("疑似银行木马", "com.bank.update.svc", TargetKind.APK),
    Sample("重打包破解应用", "com.tencent.mm.mod.unlock", TargetKind.APK),
    Sample("系统应用", "com.android.settings", TargetKind.APK),
    Sample("高熵加壳文件", "/sdcard/Download/free_vip_patch_v3.2.zip", TargetKind.FILE),
    Sample("钓鱼网址", "http://alipay-account.verify-free.top/login", TargetKind.URL),
)

/** 扫描页 —— 十引擎流水线可视化 + 置信度裁决报告 + 全盘体检。 */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun ScanScreen(actions: ShieldActions, onNavigate: (String) -> Unit) {
    val ui by actions.ui.collectAsStateWithLifecycle()
    val scan = ui.scan
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        SectionHeader(
            overline = "Deep scan",
            title = "目标扫描",
            trailing = {
                StatusPill(
                    text = when (scan.phase) {
                        ScanPhase.IDLE -> "引擎待命"
                        ScanPhase.RUNNING -> "判定中 ${formatDuration(scan.elapsedMs)}"
                        ScanPhase.DONE -> "扫描完成"
                        ScanPhase.FAILED -> "扫描失败"
                    },
                    tone = when (scan.phase) {
                        ScanPhase.RUNNING -> PillTone.TEAL
                        ScanPhase.FAILED -> PillTone.RED
                        else -> PillTone.EMERALD
                    },
                )
            },
        )

        /* ─── 目标输入 ─── */
        GlassCard(contentPadding = PaddingValues(16.dp)) {
            OutlinedTextField(
                value = scan.target,
                onValueChange = actions::setScanTarget,
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("输入 APK 包名 / 文件路径 / 网址…") },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                enabled = scan.phase != ScanPhase.RUNNING,
                trailingIcon = {
                    if (scan.target.isNotEmpty()) {
                        IconButton(onClick = { actions.setScanTarget("") }) { Icon(Icons.Filled.Close, contentDescription = "清空输入") }
                    }
                },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { actions.scan() }),
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TargetKind.entries.forEach { kind ->
                    val selected = scan.kind == kind
                    Surface(
                        onClick = { actions.setScanKind(kind) },
                        enabled = scan.phase != ScanPhase.RUNNING,
                        shape = RoundedCornerShape(50),
                        color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                        border = if (selected) androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)) else null,
                    ) {
                        Text(
                            text = kindLabel(kind),
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = actions::scan,
                    enabled = scan.phase != ScanPhase.RUNNING,
                    modifier = Modifier.weight(1f).height(52.dp),
                    shape = RoundedCornerShape(18.dp),
                ) {
                    if (scan.phase == ScanPhase.RUNNING) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        Spacer(Modifier.width(10.dp))
                        Text("十引擎判定中")
                    } else {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (scan.report == null) "开始扫描" else "重新扫描", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            androidx.compose.foundation.layout.FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SAMPLES.forEach { s ->
                    Surface(
                        onClick = {
                            actions.setScanTarget(s.target)
                            actions.setScanKind(s.kind)
                        },
                        enabled = scan.phase != ScanPhase.RUNNING,
                        shape = RoundedCornerShape(50),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.7f),
                    ) {
                        Text(
                            text = s.label,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        /* ─── 雷达 + 引擎阶段 ─── */
        GlassCard(contentPadding = PaddingValues(20.dp)) {
            RadarScope(
                running = scan.phase == ScanPhase.RUNNING,
                hits = when (scan.report?.verdict) {
                    ThreatVerdict.MALICIOUS -> 5
                    ThreatVerdict.SUSPICIOUS -> 3
                    ThreatVerdict.UNKNOWN -> 2
                    ThreatVerdict.CLEAN -> 1
                    null -> 0
                },
                accent = scan.report?.let { ShieldTokens.verdictAccent(it.verdict.name) } ?: ShieldTokens.emerald,
            )
            Text(
                text = when {
                    scan.phase == ScanPhase.RUNNING -> "十引擎并行判定中 · ${formatDuration(scan.elapsedMs)}"
                    scan.phase == ScanPhase.FAILED -> scan.error?.let { "引擎异常：$it" } ?: "引擎异常"
                    scan.report != null -> "扫描完成 · 耗时 ${formatDuration(scan.report!!.durationMs)}"
                    else -> "引擎待命 · 输入目标或选择示例样本"
                },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            val stages = if (scan.stages.isEmpty()) {
                ShieldViewModel.STAGES.map { it.copy(status = StageStatus.PENDING) }
            } else {
                scan.stages
            }
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                stages.forEachIndexed { i, s -> StageRow(index = i, stage = s) }
            }
        }

        /* ─── 裁决报告 ─── */
        scan.report?.let { report ->
            Spacer(Modifier.height(16.dp))
            VerdictCard(report, scan.decision?.action, scan.recordedEventId, ui.events.firstOrNull { it.id == scan.recordedEventId }?.action, actions)
        }
        scan.error?.let {
            Spacer(Modifier.height(12.dp))
            StatusPill(text = "fail-closed：扫描失败不视为安全", tone = PillTone.AMBER)
        }
        if (scan.recordedEventId != null) {
            TextButton(onClick = { onNavigate(ShieldDestinationKeys.EVENTS) }) {
                Icon(Icons.Filled.RemoveCircleOutline, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("在拦截记录中查看处置台账")
            }
        }

        Spacer(Modifier.height(16.dp))

        /* ─── 全盘体检 ─── */
        FullScanCard(actions = actions, ui = ui)
    }
}

/** 阶段行：序号 / 名称 / 说明或真实回填 / 分值 / 状态。 */
@Composable
private fun StageRow(index: Int, stage: StageState) {
    val active = stage.status == StageStatus.RUNNING
    val done = stage.status == StageStatus.DONE
    val skipped = stage.status == StageStatus.SKIPPED
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(
                when {
                    active -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f)
                    done -> MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.6f)
                    else -> Color.Transparent
                },
            )
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(30.dp)
                .background(
                    when {
                        active -> MaterialTheme.colorScheme.primary.copy(alpha = 0.2f)
                        done -> MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                        else -> MaterialTheme.colorScheme.surfaceContainerHighest
                    },
                    CircleShape,
                ),
            contentAlignment = Alignment.Center,
        ) {
            when {
                active -> CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                done -> Icon(Icons.Filled.Check, contentDescription = "完成", modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.primary)
                skipped -> Icon(Icons.Filled.Minimize, contentDescription = "无输入", modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f))
                else -> Text("${index + 1}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = "${index + 1}. ${stage.label}",
                style = MaterialTheme.typography.titleSmall,
                color = if (skipped) MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f) else MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = if (done && stage.note != null) stage.note!! else if (skipped) "对本目标无输入（不参与融合）" else stage.desc,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (done && stage.score != null) {
            Spacer(Modifier.width(8.dp))
            val score = stage.score!!
            val color = scoreColor(score)
            Surface(shape = RoundedCornerShape(50), color = color.copy(alpha = 0.14f)) {
                Text(
                    text = "$score",
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                    style = MaterialTheme.typography.labelMedium,
                    color = color,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

/** 雷达：同心刻度 + 旋转扫描扇区（运行中）+ 命中脉冲点（报告回填）。 */
@Composable
private fun RadarScope(running: Boolean, hits: Int, accent: Color, modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "radar")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 4_500, easing = LinearEasing)),
        label = "sweep",
    )
    val pulse by transition.animateFloat(
        initialValue = 0.4f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 1_600)),
        label = "pulse",
    )
    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(216.dp)) {
            val radius = size.minDimension / 2f - 4.dp.toPx()
            val center = Offset(size.width / 2f, size.height / 2f)
            drawCircle(accent.copy(alpha = 0.18f), radius, center, style = Stroke(1.5.dp.toPx()))
            listOf(0.72f, 0.44f).forEach {
                drawCircle(accent.copy(alpha = 0.12f), radius * it, center, style = Stroke(1.dp.toPx()))
            }
            drawLine(accent.copy(alpha = 0.08f), Offset(center.x - radius, center.y), Offset(center.x + radius, center.y), 1.dp.toPx())
            drawLine(accent.copy(alpha = 0.08f), Offset(center.x, center.y - radius), Offset(center.x, center.y + radius), 1.dp.toPx())
            if (running) {
                rotate(angle, center) {
                    drawArc(
                        brush = Brush.sweepGradient(listOf(accent.copy(alpha = 0.42f), accent.copy(alpha = 0.06f), Color.Transparent), center),
                        startAngle = 0f,
                        sweepAngle = 70f,
                        useCenter = true,
                        topLeft = Offset(center.x - radius, center.y - radius),
                        size = androidx.compose.ui.geometry.Size(radius * 2, radius * 2),
                    )
                }
            }
            repeat(hits) { i ->
                val a = Math.toRadians((i * 67 + 23).toDouble())
                val d = radius * (0.3f + (i * 0.13f).coerceAtMost(0.55f))
                val p = Offset(center.x + (d * kotlin.math.cos(a)).toFloat(), center.y + (d * kotlin.math.sin(a)).toFloat())
                drawCircle(ShieldTokens.red.copy(alpha = 0.25f), 9.dp.toPx() * pulse, p)
                drawCircle(ShieldTokens.red, 3.5.dp.toPx(), p)
            }
            drawCircle(accent.copy(alpha = if (running) 0.22f else 0.12f), 26.dp.toPx(), center)
            drawCircle(accent.copy(alpha = 0.6f), 26.dp.toPx(), center, style = Stroke(1.dp.toPx()))
        }
        Icon(
            imageVector = if (running) Icons.Filled.Radar else Icons.Filled.GppGood,
            contentDescription = null,
            tint = accent,
            modifier = Modifier.size(22.dp),
        )
    }
}

/** 裁决卡：置信度环 + 结论 + 家族 / 谱系 + 三指标 + 策略裁决 + 处置动作。 */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
private fun VerdictCard(
    report: com.abyss.plugin.virusguard.engine.VerdictReport,
    action: DisposalAction?,
    eventId: Long?,
    eventAction: EventAction?,
    actions: ShieldActions,
) {
    val accent = ShieldTokens.verdictAccent(report.verdict.name)
    GlassCard(contentPadding = PaddingValues(20.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AnimatedProgressRing(
                progress = report.confidence / 100f,
                color = accent,
                modifier = Modifier.size(124.dp),
                stroke = 11.dp,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("${report.confidence}%", style = MaterialTheme.typography.titleLarge, color = accent, fontWeight = FontWeight.Bold)
                    Text("置信度", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f)) {
                androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusPill(text = report.verdict.labelZh(), tone = verdictTone(report.verdict))
                    report.family?.let { StatusPill(text = it, tone = PillTone.RED) }
                    report.lineage?.let { StatusPill(text = "谱系 ${it.family} ${it.similarity}%", tone = PillTone.AMBER) }
                    if (report.whitelisted) StatusPill(text = "白名单", tone = PillTone.EMERALD)
                }
                Spacer(Modifier.height(8.dp))
                Text(report.target, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(
                    "SHA-256 ${report.sha256.take(20)}… · ${kindLabel(report.kind)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Metric("融合风险", "${report.fusedScore}", accent, Modifier.weight(1f))
            Metric("信号数", "${report.signals.size}", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
            Metric("参与引擎", "${report.engines.count { it.confidence > 0 }}", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
        }
        if (action != null && action != DisposalAction.ALLOW && eventId != null) {
            Spacer(Modifier.height(14.dp))
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = (if (action == DisposalAction.QUARANTINE || action == DisposalAction.BLOCK) ShieldTokens.amber else ShieldTokens.zinc).copy(alpha = 0.12f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = ShieldTokens.amber, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            when (action) {
                                DisposalAction.BLOCK -> "策略裁决：阻断（安装会话拦截）"
                                DisposalAction.QUARANTINE -> "策略裁决：隔离冻结（可恢复）"
                                DisposalAction.NOTIFY -> "策略裁决：提示并等待人工确认"
                                DisposalAction.ALLOW -> "放行"
                            },
                            style = MaterialTheme.typography.labelLarge,
                        )
                        Text("不会静默卸载 —— 处置只由您显式触发", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            if (eventAction != EventAction.ALLOWED) {
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (eventAction != EventAction.QUARANTINED) {
                        OutlinedButton(
                            onClick = { actions.quarantineEvent(eventId) },
                            modifier = Modifier.weight(1f).height(44.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(Icons.Filled.Archive, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("隔离冻结")
                        }
                    }
                    OutlinedButton(
                        onClick = { actions.allowAndTrust(eventId) },
                        modifier = Modifier.weight(1f).height(44.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Filled.GppGood, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("放行并信任")
                    }
                }
            }
        }
    }

    Spacer(Modifier.height(12.dp))
    GlassCard(contentPadding = PaddingValues(16.dp)) {
        Text("引擎评分", style = MaterialTheme.typography.labelLarge)
        Spacer(Modifier.height(10.dp))
        val engaged = report.engines.filter { it.confidence > 0 }
        engaged.forEach { LinearScoreBar(label = it.label, score = it.score, modifier = Modifier.padding(vertical = 3.dp)) }
        val idle = report.engines.filter { it.confidence == 0 }
        if (idle.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(
                "无输入（退出融合）：" + idle.joinToString("、") { it.label },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
            )
        }
    }

    if (report.traces.isNotEmpty()) {
        Spacer(Modifier.height(12.dp))
        GlassCard(contentPadding = PaddingValues(16.dp)) {
            Text("模拟引爆轨迹（静态推断，非真实沙箱）", style = MaterialTheme.typography.labelLarge)
            Spacer(Modifier.height(8.dp))
            report.traces.forEach { t ->
                Row(Modifier.padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
                    Surface(shape = CircleShape, color = scoreColor(t.risk).copy(alpha = 0.18f)) {
                        Text("${t.risk}", modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp), style = MaterialTheme.typography.labelSmall, color = scoreColor(t.risk))
                    }
                    Spacer(Modifier.width(10.dp))
                    Text(t.message, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                }
            }
        }
    }

    Spacer(Modifier.height(12.dp))
    GlassCard(contentPadding = PaddingValues(16.dp)) {
        Text("判定理由链（${report.signals.size} 条，可审计回放）", style = MaterialTheme.typography.labelLarge)
        Spacer(Modifier.height(8.dp))
        report.signals.take(14).forEach { s ->
            Row(Modifier.padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
                Box(
                    Modifier
                        .padding(top = 5.dp)
                        .size(8.dp)
                        .background(severityColor(s.severity), CircleShape),
                )
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(s.message, style = MaterialTheme.typography.bodySmall)
                    Text("${s.source} · 权重 ${s.weight}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f))
                }
            }
        }
    }
}

@Composable
private fun Metric(label: String, value: String, accent: Color, modifier: Modifier = Modifier) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.8f),
        modifier = modifier,
    ) {
        Column(Modifier.padding(vertical = 10.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.titleLarge, color = accent, fontWeight = FontWeight.Bold)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** 全盘体检：两个入口 + 进度 + 可取消。 */
@Composable
private fun FullScanCard(actions: ShieldActions, ui: com.abyss.plugin.virusguard.ui.state.ShieldUi) {
    val fs = ui.fullScan
    SectionHeader(overline = "Full scan", title = "全盘体检")
    GlassCard(contentPadding = PaddingValues(16.dp)) {
        Text(
            "对已装应用逐个采集 PackageManager 事实（权限 / 签名 / 结构 / 载荷熵）并进入十引擎判定；发现项自动记入台账。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(12.dp))
        if (fs.running) {
            LinearProgressIndicator(
                progress = { fs.done.toFloat() / fs.total.coerceAtLeast(1) },
                modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(50)),
            )
            Spacer(Modifier.height(8.dp))
            Text("正在体检 ${fs.done}/${fs.total}：${fs.current.ifEmpty { "…" }}", style = MaterialTheme.typography.bodySmall)
            Text("已发现 ${fs.findings.size} 项需要关注", style = MaterialTheme.typography.labelMedium, color = ShieldTokens.amber)
            Spacer(Modifier.height(10.dp))
            OutlinedButton(onClick = actions::cancelFullScan, modifier = Modifier.wrapContentWidth().height(42.dp), shape = RoundedCornerShape(14.dp)) {
                Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("中止体检")
            }
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { actions.fullScan(includeSystem = false) },
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Icon(Icons.Filled.GppGood, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("体检第三方应用")
                }
                OutlinedButton(
                    onClick = { actions.fullScan(includeSystem = true) },
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("含系统应用")
                }
            }
            fs.lastCompletedAt?.let {
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.RemoveCircleOutline, contentDescription = null, modifier = Modifier.size(14.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.width(6.dp))
                    Text(
                        "上次体检 ${formatTime(it)} · ${fs.done} 个应用 · 发现 ${fs.findings.size} 项" + if (fs.done < fs.total) "（已中止）" else "",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/* ─── 本页私有映射（避免与 ScreenFormat.kt 顶层函数重名）────────────────── */

private fun kindLabel(kind: TargetKind): String = when (kind) {
    TargetKind.APK -> "APK"
    TargetKind.FILE -> "文件"
    TargetKind.URL -> "网址"
}

private fun verdictTone(verdict: ThreatVerdict): PillTone = when (verdict) {
    ThreatVerdict.CLEAN -> PillTone.EMERALD
    ThreatVerdict.SUSPICIOUS -> PillTone.AMBER
    ThreatVerdict.MALICIOUS -> PillTone.RED
    ThreatVerdict.UNKNOWN -> PillTone.ZINC
}

private fun severityColor(severity: Severity): Color = when (severity) {
    Severity.MALICIOUS -> ShieldTokens.red
    Severity.SUSPICIOUS -> ShieldTokens.amber
    Severity.UNKNOWN -> ShieldTokens.zinc
    Severity.CLEAN -> ShieldTokens.emerald
}

private fun scoreColor(score: Int): Color = when {
    score >= 70 -> ShieldTokens.red
    score >= 40 -> ShieldTokens.amber
    else -> ShieldTokens.emerald
}

