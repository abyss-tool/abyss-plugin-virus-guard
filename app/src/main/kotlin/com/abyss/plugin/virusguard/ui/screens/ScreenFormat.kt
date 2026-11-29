package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.HourglassEmpty
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import com.abyss.plugin.virusguard.data.EventAction
import com.abyss.plugin.virusguard.data.EventSeverity
import com.abyss.plugin.virusguard.data.QuarantineMethod
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 屏幕层共用工具（Task 3-b）—— 五个页面共用的格式化与「数据枚举 → 展示文案 / 语义色」映射。
 *
 * 纪律：
 *  - 纯函数、无状态、无 Android 框架依赖（Preview 与 JVM 侧均可安全调用）；
 *  - 时间按系统本地时区 / 地区格式化，与系统通知栏一致，不做 UTC 换算；
 *  - 枚举 → 中文文案只在这里定义一次，避免同一事件在不同页面叫法漂移。
 */

/** 时间戳（毫秒）→ 「MM-dd HH:mm」（本地时区）。 */
fun formatTime(ts: Long): String =
    SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date(ts))

/**
 * 时长（毫秒）→ 人读文案：< 1 秒以毫秒计；< 1 分钟保留一位小数秒；
 * 其余为「x 分 y 秒」。负值按 0 处理，避免计时器首帧出现怪异文案。
 */
fun formatDuration(ms: Long): String {
    val safe = ms.coerceAtLeast(0L)
    return when {
        safe < 1_000L -> "$safe ms"
        safe < 60_000L -> String.format(Locale.getDefault(), "%.1f 秒", safe / 1_000.0)
        else -> {
            val minutes = safe / 60_000L
            val seconds = (safe % 60_000L) / 1_000L
            if (seconds == 0L) "$minutes 分" else "$minutes 分 $seconds 秒"
        }
    }
}

/** 判定结论 → 中文结论词（扫描页 / 事件页共用）。 */
fun ThreatVerdict.labelZh(): String = when (this) {
    ThreatVerdict.CLEAN -> "安全"
    ThreatVerdict.SUSPICIOUS -> "可疑"
    ThreatVerdict.MALICIOUS -> "恶意"
    ThreatVerdict.UNKNOWN -> "未知"
}

/** 事件严重度 → 中文标签（高危 / 中危 / 低危）。 */
fun EventSeverity.labelZh(): String = when (this) {
    EventSeverity.CRITICAL -> "高危"
    EventSeverity.WARNING -> "中危"
    EventSeverity.INFO -> "低危"
}

/** 事件严重度 → 强调色。 */
fun EventSeverity.accent(): Color = when (this) {
    EventSeverity.CRITICAL -> ShieldTokens.red
    EventSeverity.WARNING -> ShieldTokens.amber
    EventSeverity.INFO -> ShieldTokens.emerald
}

/** 隔离方式 → 中文标签（隔离保险库）。 */
fun QuarantineMethod.labelZh(): String = when (this) {
    QuarantineMethod.DISABLE_COMPONENTS -> "组件冻结"
    QuarantineMethod.SUSPEND_USER -> "挂起应用"
    QuarantineMethod.VAULT_FILE -> "文件入库"
}

/**
 * 处置状态的展示三元组：图标 / 强调色 / 中文标签。
 *
 * @param icon   台账卡片左侧圆形底内的图标
 * @param color  圆底 16% 透明填充 + 图标着色
 * @param label  状态胶囊文案
 */
data class EventActionVisual(val icon: ImageVector, val color: Color, val label: String)

/** 处置状态 → 图标 / 强调色 / 中文标签（拦截记录与总览最近事件共用）。 */
fun EventAction.visual(): EventActionVisual = when (this) {
    EventAction.BLOCKED -> EventActionVisual(Icons.Filled.GppBad, ShieldTokens.red, "已拦截")
    EventAction.QUARANTINED -> EventActionVisual(Icons.Filled.Archive, ShieldTokens.amber, "已隔离")
    EventAction.PENDING -> EventActionVisual(Icons.Filled.HourglassEmpty, ShieldTokens.zinc, "待处理")
    EventAction.ALLOWED -> EventActionVisual(Icons.Filled.CheckCircle, ShieldTokens.emerald, "已放行")
}

/** 处置状态 → 状态胶囊色调。 */
fun EventAction.pillTone(): PillTone = when (this) {
    EventAction.BLOCKED -> PillTone.RED
    EventAction.QUARANTINED -> PillTone.AMBER
    EventAction.PENDING -> PillTone.ZINC
    EventAction.ALLOWED -> PillTone.EMERALD
}

/** 事件严重度 → 状态胶囊色调。 */
fun EventSeverity.pillTone(): PillTone = when (this) {
    EventSeverity.CRITICAL -> PillTone.RED
    EventSeverity.WARNING -> PillTone.AMBER
    EventSeverity.INFO -> PillTone.EMERALD
}
