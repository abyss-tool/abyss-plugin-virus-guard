package com.abyss.plugin.virusguard.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/**
 * 纯 Material 3 基础积木（Task 3-a）。
 *
 * 全部基于 androidx.compose.material3 组件与主题令牌（colorScheme / typography /
 * shapes），不含玻璃材质 —— 玻璃容器见 ui.glass 包；屏幕层只用本文件 +
 * glass 包即可拼出完整页面。所有组件均无内置 onClick 空实现。
 */

/**
 * 卡片容器：默认 M3 Card（surfaceContainerHigh 底、shapes.large 圆角）。
 *
 * @param onClick 非空即为可点击卡片（material3 Card(onClick) 自带涟漪与语义），
 *  为空则渲染纯展示卡片 —— 不要为了「以后可能点」传空 lambda（CI R1 红线）。
 * @param contentPadding 内容内边距，默认 20dp
 */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    contentPadding: PaddingValues = PaddingValues(20.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)
    val shape = MaterialTheme.shapes.large
    if (onClick != null) {
        Card(onClick = onClick, modifier = modifier, shape = shape, colors = colors) {
            Column(Modifier.padding(contentPadding), content = content)
        }
    } else {
        Card(modifier = modifier, shape = shape, colors = colors) {
            Column(Modifier.padding(contentPadding), content = content)
        }
    }
}

/**
 * 分节标题：英文 overline（labelSmall 大写、主色、1.2sp 字距）+ 中文标题
 * （titleMedium），右侧 [trailing] 插槽对齐行尾（计数、状态标签等）。
 * 可选参数一律具名传参（overline / trailing）。
 */
@Composable
fun SectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    overline: String? = null,
    trailing: (@Composable RowScope.() -> Unit)? = null,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        if (overline != null) {
            Text(
                text = overline.uppercase(),
                style = MaterialTheme.typography.labelSmall.copy(letterSpacing = 1.2.sp),
                color = MaterialTheme.colorScheme.primary,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            trailing?.invoke(this)
        }
    }
}

/**
 * 统计瓦片：surfaceContainer 底 + 标签（bodySmall）+ 数值（headlineSmall，
 * [accent] 着色）+ 可选单位（labelSmall）。
 */
@Composable
fun StatTile(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    unit: String? = null,
    accent: Color = ShieldTokens.emerald,
) {
    Column(
        modifier = modifier
            .clip(MaterialTheme.shapes.medium)
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(16.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.Bottom) {
            Text(
                text = value,
                style = MaterialTheme.typography.headlineSmall,
                color = accent,
            )
            if (unit != null) {
                Text(
                    text = unit,
                    style = MaterialTheme.typography.labelSmall,
                    color = accent.copy(alpha = 0.72f),
                    modifier = Modifier.padding(start = 4.dp, bottom = 3.dp),
                )
            }
        }
    }
}

/** 状态标签色调（全部映射到 M3 色彩角色）。 */
enum class PillTone { EMERALD, TEAL, AMBER, RED, ZINC }

/**
 * 状态胶囊标签：容器色 + 对比前景色（EMERALD → primaryContainer，
 * TEAL → secondaryContainer，AMBER → tertiaryContainer，RED → errorContainer，
 * ZINC → surfaceContainerHighest），可选前置插槽（如脉冲圆点）。
 */
@Composable
fun StatusPill(
    text: String,
    modifier: Modifier = Modifier,
    tone: PillTone = PillTone.EMERALD,
    leading: (@Composable () -> Unit)? = null,
) {
    val scheme = MaterialTheme.colorScheme
    val (container, onContainer) = when (tone) {
        PillTone.EMERALD -> scheme.primaryContainer to scheme.onPrimaryContainer
        PillTone.TEAL -> scheme.secondaryContainer to scheme.onSecondaryContainer
        PillTone.AMBER -> scheme.tertiaryContainer to scheme.onTertiaryContainer
        PillTone.RED -> scheme.errorContainer to scheme.onErrorContainer
        PillTone.ZINC -> scheme.surfaceContainerHighest to scheme.onSurfaceVariant
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = container,
        contentColor = onContainer,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            leading?.invoke()
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                color = onContainer,
                maxLines = 1,
            )
        }
    }
}

/**
 * 动画环形进度：轨道圆 + 主色弧（1.2s tween），[content] 居中叠加（如百分比文字）。
 * 尺寸由调用方通过 [modifier] 指定（如 `Modifier.size(120.dp)`）。
 *
 * @param progress 0f..1f
 * @param stroke 环宽，默认 10dp
 * @param trackColor 轨道色，默认 outlineVariant
 */
@Composable
fun AnimatedProgressRing(
    progress: Float,
    color: Color,
    modifier: Modifier = Modifier,
    stroke: Dp = 10.dp,
    trackColor: Color = MaterialTheme.colorScheme.outlineVariant,
    content: (@Composable BoxScope.() -> Unit)? = null,
) {
    val animated by animateFloatAsState(
        targetValue = progress.coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 1_200, easing = FastOutSlowInEasing),
        label = "ringProgress",
    )
    val strokePx = with(LocalDensity.current) { stroke.toPx() }
    Box(
        modifier = modifier.semantics { progressBarRangeInfo = ProgressBarRangeInfo(animated, 0f..1f, 0) },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            // 以短边为直径画正圆，非正方形容器下居中
            val diameter = size.minDimension - strokePx
            val topLeft = Offset((size.width - diameter) / 2f, (size.height - diameter) / 2f)
            val arcSize = Size(diameter, diameter)
            drawCircle(
                color = trackColor,
                radius = diameter / 2f,
                center = center,
                style = Stroke(width = strokePx),
            )
            drawArc(
                color = color,
                startAngle = -90f,
                sweepAngle = 360f * animated,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = strokePx, cap = StrokeCap.Round),
            )
        }
        content?.invoke(this)
    }
}

/**
 * 线性评分条：标签（固定 72dp）+ 进度条 + 等宽数值。
 * 分值 ≥70 红 / ≥40 琥珀 / 其余祖母绿（风险越高越红）。
 *
 * @param score 0..100
 */
@Composable
fun LinearScoreBar(
    label: String,
    score: Int,
    modifier: Modifier = Modifier,
) {
    val color = when {
        score >= 70 -> ShieldTokens.red
        score >= 40 -> ShieldTokens.amber
        else -> ShieldTokens.emerald
    }
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(72.dp),
            maxLines = 1,
        )
        LinearProgressIndicator(
            progress = { (score / 100f).coerceIn(0f, 1f) },
            modifier = Modifier
                .weight(1f)
                .height(6.dp),
            color = color,
            trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
            strokeCap = StrokeCap.Round,
        )
        Text(
            text = score.coerceIn(0, 100).toString(),
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
            color = color,
            textAlign = TextAlign.End,
            modifier = Modifier.widthIn(min = 28.dp),
        )
    }
}

/** 空态：72dp 圆底图标 + 标题 + 说明，居中排列。 */
@Composable
fun EmptyState(
    icon: ImageVector,
    title: String,
    message: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(72.dp)
                .background(MaterialTheme.colorScheme.surfaceContainerHigh, shape = CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(32.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

/**
 * 数字滚动：首次出现从 0 计数到 [target]（600ms），之后每次 target 变化平滑过渡。
 * 用于统计面板的实时计数。
 */
@Composable
fun AnimatedCount(
    target: Int,
    modifier: Modifier = Modifier,
    style: TextStyle = MaterialTheme.typography.headlineSmall,
    color: Color = MaterialTheme.colorScheme.onSurface,
) {
    // 首帧强制从 0 起算，保证首次进入即可看到滚动效果
    var started by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { started = true }
    val value by animateIntAsState(
        targetValue = if (started) target else 0,
        animationSpec = tween(durationMillis = 600, easing = FastOutSlowInEasing),
        label = "animatedCount",
    )
    Text(text = value.toString(), modifier = modifier, style = style, color = color)
}
