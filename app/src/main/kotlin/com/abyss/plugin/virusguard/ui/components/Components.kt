package com.abyss.plugin.virusguard.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.engine.EngineScore
import com.abyss.plugin.virusguard.engine.ThreatVerdict

/**
 * 语义色角色（M3 纪律：判定语义复用色彩角色，不自造色值）。
 * @param container 填充色 @param content 前景色 @param icon 图标
 */
data class VerdictTone(
    val container: Color,
    val content: Color,
    val icon: ImageVector,
)

@Composable
fun ThreatVerdict.tone(): VerdictTone {
    val cs = MaterialTheme.colorScheme
    return when (this) {
        ThreatVerdict.MALICIOUS -> VerdictTone(cs.errorContainer, cs.onErrorContainer, GuardIcons.ShieldWarning)
        ThreatVerdict.SUSPICIOUS -> VerdictTone(cs.tertiaryContainer, cs.onTertiaryContainer, GuardIcons.Bug)
        ThreatVerdict.UNKNOWN -> VerdictTone(cs.surfaceVariant, cs.onSurfaceVariant, GuardIcons.Help)
        ThreatVerdict.CLEAN -> VerdictTone(cs.primaryContainer, cs.onPrimaryContainer, GuardIcons.ShieldCheck)
    }
}

fun ThreatVerdict.label(): String = when (this) {
    ThreatVerdict.MALICIOUS -> "恶意"
    ThreatVerdict.SUSPICIOUS -> "可疑"
    ThreatVerdict.UNKNOWN -> "未知"
    ThreatVerdict.CLEAN -> "安全"
}

/**
 * 判定徽章：M3 `Surface` + 色彩角色（容器 / 内容成对取自 colorScheme，对比度由 M3 角色保证）。
 * 非交互 —— M3 的 Chip 族都是可交互组件，状态标签按规范用 Surface 承载。
 */
@Composable
fun VerdictBadge(verdict: ThreatVerdict, modifier: Modifier = Modifier, compact: Boolean = false) {
    val tone = verdict.tone()
    Surface(
        color = tone.container,
        contentColor = tone.content,
        shape = MaterialTheme.shapes.small,
        modifier = modifier,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = if (compact) 8.dp else 10.dp, vertical = if (compact) 3.dp else 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Icon(tone.icon, contentDescription = null, modifier = Modifier.size(if (compact) 14.dp else 16.dp))
            Text(text = verdict.label(), style = MaterialTheme.typography.labelMedium)
        }
    }
}

/** 风险分条（M3 LinearProgressIndicator，带角色色与数值）。 */
@Composable
fun ScoreBar(score: Int, modifier: Modifier = Modifier, label: String? = null) {
    val cs = MaterialTheme.colorScheme
    val track = when {
        score >= 65 -> cs.error
        score >= 38 -> cs.tertiary
        else -> cs.primary
    }
    Column(modifier = modifier) {
        if (label != null) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(label, style = MaterialTheme.typography.labelMedium, color = cs.onSurfaceVariant)
                Text("$score", style = MaterialTheme.typography.labelMedium, color = cs.onSurfaceVariant)
            }
            Spacer(Modifier.height(4.dp))
        }
        LinearProgressIndicator(
            progress = { (score / 100f).coerceIn(0f, 1f) },
            color = track,
            trackColor = cs.surfaceVariant,
            modifier = Modifier.fillMaxWidth().height(6.dp),
        )
    }
}

/** 单引擎评分行（M3 ListItem：标题 + 说明 + 尾部分数条）。 */
@Composable
fun EngineScoreRow(engine: EngineScore, modifier: Modifier = Modifier) {
    ListItem(
        headlineContent = { Text(engine.label, style = MaterialTheme.typography.titleSmall) },
        supportingContent = {
            Column {
                Text(engine.note, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(6.dp))
                ScoreBar(engine.score)
            }
        },
        trailingContent = {
            Column(horizontalAlignment = Alignment.End) {
                Text("${engine.score}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text("置信 ${engine.confidence}%", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        modifier = modifier,
    )
}

/** 信息卡（M3 Card · filled 变体，容器色走 surfaceContainerLow）。 */
@Composable
fun InfoCard(
    title: String,
    body: String,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    tone: VerdictTone? = null,
    actions: (@Composable () -> Unit)? = null,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = tone?.container ?: MaterialTheme.colorScheme.surfaceContainerLow,
            contentColor = tone?.content ?: MaterialTheme.colorScheme.onSurface,
        ),
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (icon != null) {
                    Icon(icon, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                }
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.size(4.dp))
            Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (actions != null) {
                Spacer(Modifier.size(10.dp))
                actions()
            }
        }
    }
}

/** 统计小卡（M3 ElevatedCard）。 */
@Composable
fun StatCard(value: String, label: String, modifier: Modifier = Modifier, icon: ImageVector = GuardIcons.Shield) {
    androidx.compose.material3.ElevatedCard(modifier = modifier) {
        Column(Modifier.padding(14.dp)) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
            Spacer(Modifier.size(6.dp))
            Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** 分节标题（M3 subtitle / label 语义，取 primary 色以区分层级）。 */
@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Box(modifier = modifier.padding(top = 8.dp, bottom = 4.dp)) {
        Text(text, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
    }
}
