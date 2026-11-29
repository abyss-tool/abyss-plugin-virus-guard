package com.abyss.plugin.virusguard.ui.glass

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
// 同名图标的线框/实心两套分属不同包（Radar / Memory），按 Compose 惯例整包导入
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/** 底部导航目的地键（rememberSaveable 持久化用，改名即破坏已保存状态）。 */
object ShieldDestinationKeys {
    const val SHIELD = "shield"
    const val SCAN = "scan"
    const val EVENTS = "events"
    const val ENGINE = "engine"
    const val SETTINGS = "settings"
}

/**
 * 一个导航目的地。
 *
 * @property key 稳定键（保存/恢复选中态用）
 * @property label 简体中文标签
 * @property icon 未选中线框图标
 * @property selectedIcon 选中实心图标
 */
data class NavDestination(
    val key: String,
    val label: String,
    val icon: ImageVector,
    val selectedIcon: ImageVector,
)

/**
 * 病毒拦截五个主目的地（material-icons-extended 安全语义图标）：
 * 防护 / 扫描 / 拦截 / 引擎 / 设置。
 *
 * 注：extended 1.7.8 图标集中不存在 ShieldCheck / ShieldAlert / ScanSearch / Cpu
 * （属 Lucide 命名），等价替换为 GppGood / GppBad / Radar / Memory。
 */
val ShieldDestinations: List<NavDestination> = listOf(
    NavDestination(
        key = ShieldDestinationKeys.SHIELD,
        label = "防护",
        icon = Icons.Outlined.Shield,
        selectedIcon = Icons.Filled.GppGood,
    ),
    NavDestination(
        key = ShieldDestinationKeys.SCAN,
        label = "扫描",
        icon = Icons.Outlined.Radar,
        selectedIcon = Icons.Filled.Radar,
    ),
    NavDestination(
        key = ShieldDestinationKeys.EVENTS,
        label = "拦截",
        icon = Icons.Outlined.GppBad,
        selectedIcon = Icons.Filled.BugReport,
    ),
    NavDestination(
        key = ShieldDestinationKeys.ENGINE,
        label = "引擎",
        icon = Icons.Outlined.Memory,
        selectedIcon = Icons.Filled.Memory,
    ),
    NavDestination(
        key = ShieldDestinationKeys.SETTINGS,
        label = "设置",
        icon = Icons.Outlined.Settings,
        selectedIcon = Icons.Filled.Settings,
    ),
)

/** 选中指示胶囊形（高度 30dp，50% 圆角即胶囊）。 */
private val PillShape = RoundedCornerShape(50)

/**
 * 液态玻璃底部导航条。
 *
 * - 容器为 [LiquidGlassBox]（32dp 圆角），内部一行等宽目的地按钮；
 * - 每个按钮 64dp 高、最小 56dp 宽，选中项背后有弹簧缩放的指示胶囊
 *   （主色 16% 填充 + 30% 描边）与图标后方径向辉光；
 * - 语义：[Role.Tab] + contentDescription，切换时触感反馈；
 * - 系统导航栏 insets 由调用方通过 [modifier] 处理（本组件不消费 insets）。
 *
 * @param destinations 目的地列表
 * @param selectedKey 当前选中键
 * @param onSelect 点击回调（已含触感反馈，调用方只需切状态）
 * @param modifier 外层修饰（insets / 外边距 / 宽度在此叠加）
 * @param footer 可选页脚插槽，渲染在按钮行上方（如一行状态文案）
 */
@Composable
fun LiquidGlassNavBar(
    destinations: List<NavDestination>,
    selectedKey: String,
    onSelect: (NavDestination) -> Unit,
    modifier: Modifier = Modifier,
    footer: (@Composable () -> Unit)? = null,
) {
    LiquidGlassBox(
        modifier = modifier,
        shape = RoundedCornerShape(32.dp),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Column(Modifier.fillMaxWidth()) {
            footer?.let { content ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    content()
                }
            }
            Row(Modifier.fillMaxWidth()) {
                destinations.forEach { destination ->
                    NavItem(
                        destination = destination,
                        selected = destination.key == selectedKey,
                        onSelect = { onSelect(destination) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}

/** 单个导航按钮：指示胶囊 + 辉光图标 + 标签。 */
@Composable
private fun NavItem(
    destination: NavDestination,
    selected: Boolean,
    onSelect: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val haptics = LocalHapticFeedback.current
    val pillScale by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = spring(dampingRatio = 0.7f, stiffness = 400f),
        label = "navPillScale",
    )
    val tint by animateColorAsState(
        targetValue = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = tween(durationMillis = 200),
        label = "navTint",
    )
    val glowRadius = 20.dp
    Column(
        modifier = modifier
            .height(64.dp)
            .widthIn(min = 56.dp)
            .selectable(
                selected = selected,
                role = Role.Tab,
                onClick = {
                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelect()
                },
            )
            .semantics { contentDescription = destination.label },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(contentAlignment = Alignment.Center) {
            // 指示胶囊（仅选中态可见，缩放过渡）
            if (pillScale > 0.01f) {
                Box(
                    modifier = Modifier
                        .size(width = 52.dp, height = 30.dp)
                        .graphicsLayer {
                            scaleX = pillScale
                            scaleY = pillScale
                        }
                        .background(ShieldTokens.emerald.copy(alpha = 0.16f), shape = PillShape)
                        .border(1.dp, ShieldTokens.emerald.copy(alpha = 0.30f), shape = PillShape),
                )
            }
            // 图标 + 选中态径向辉光
            Icon(
                imageVector = if (selected) destination.selectedIcon else destination.icon,
                contentDescription = null,
                tint = tint,
                modifier = Modifier
                    .size(22.dp)
                    .drawBehind {
                        if (selected) {
                            val radiusPx = glowRadius.toPx()
                            drawCircle(
                                brush = Brush.radialGradient(
                                    colors = listOf(ShieldTokens.emerald.copy(alpha = 0.45f), Color.Transparent),
                                    center = center,
                                    radius = radiusPx,
                                ),
                                radius = radiusPx,
                            )
                        }
                    },
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = destination.label,
            style = MaterialTheme.typography.labelMedium,
            color = tint,
            maxLines = 1,
        )
    }
}
