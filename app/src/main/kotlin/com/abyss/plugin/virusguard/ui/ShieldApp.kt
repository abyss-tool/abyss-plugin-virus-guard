package com.abyss.plugin.virusguard.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.abyss.plugin.virusguard.ui.glass.LiquidGlassBox
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.state.UiMessage
import kotlinx.coroutines.delay
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.components.StatusPill
import com.abyss.plugin.virusguard.ui.glass.AmbientBackdrop
import com.abyss.plugin.virusguard.ui.glass.LiquidGlassNavBar
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinationKeys
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinations
import com.abyss.plugin.virusguard.ui.screens.DashboardScreen
import com.abyss.plugin.virusguard.ui.screens.EngineScreen
import com.abyss.plugin.virusguard.ui.screens.EventsScreen
import com.abyss.plugin.virusguard.ui.screens.ScanScreen
import com.abyss.plugin.virusguard.ui.screens.SettingsScreen

/** 导航条（含外边距与系统 insets）的大致占位高度，主内容底部预留同量空间。 */
private val NavBarReserve = 120.dp

/**
 * 导航状态持有者：当前选中目的地键 + [select]。
 * 由 [rememberShieldNavigator] 创建并在重组间保持稳定。
 */
@Stable
class ShieldNavigator(private val state: MutableState<String>) {
    val selectedKey: String get() = state.value

    fun select(key: String) {
        state.value = key
    }
}

/** 基于 rememberSaveable 的导航器（进程重建 / 配置变更后恢复选中页）。 */
@Composable
fun rememberShieldNavigator(initialKey: String = ShieldDestinationKeys.SHIELD): ShieldNavigator {
    val saved = rememberSaveable { mutableStateOf(initialKey) }
    return remember(saved) { ShieldNavigator(saved) }
}

/**
 * 应用根布局：
 *  环境光背景（全屏，绘制一次）
 *  → 可滚动主内容：自绘顶栏（英文 overline + 中文标题 + 「防护已开启」脉冲状态胶囊）
 *    + 按目的地切换的页面（淡入淡出 + 轻微纵向滑动）
 *  → 底部液态玻璃导航条（悬浮在内容之上，消费系统导航栏 insets）。
 */
@Composable
fun ShieldApp(actions: ShieldActions, modifier: Modifier = Modifier) {
    val navigator = rememberShieldNavigator()
    val ui by actions.ui.collectAsStateWithLifecycle()
    Box(modifier.fillMaxSize()) {
        AmbientBackdrop()
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .windowInsetsPadding(WindowInsets.navigationBars)
                .padding(bottom = NavBarReserve),
        ) {
            ShieldTopBar(levelLabel = ui.settings.protectionLevel.label)
            AnimatedContent(
                targetState = navigator.selectedKey,
                transitionSpec = {
                    (fadeIn(tween(durationMillis = 260)) + slideInVertically { it / 24 }) togetherWith
                        (fadeOut(tween(durationMillis = 160)) + slideOutVertically { -it / 32 })
                },
                label = "screen",
            ) { key ->
                val onNavigate: (String) -> Unit = { navigator.select(it) }
                when (key) {
                    ShieldDestinationKeys.SCAN -> ScanScreen(actions, onNavigate)
                    ShieldDestinationKeys.EVENTS -> EventsScreen(actions, onNavigate)
                    ShieldDestinationKeys.ENGINE -> EngineScreen(actions, onNavigate)
                    ShieldDestinationKeys.SETTINGS -> SettingsScreen(actions, onNavigate)
                    else -> DashboardScreen(actions, onNavigate)
                }
            }
            Spacer(Modifier.size(16.dp))
        }
        ShieldMessageHost(
            message = ui.message,
            onConsume = actions::consumeMessage,
            modifier = Modifier.align(Alignment.TopCenter),
        )
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .windowInsetsPadding(WindowInsets.navigationBars)
                .padding(horizontal = 16.dp, vertical = 12.dp),
        ) {
            LiquidGlassNavBar(
                destinations = ShieldDestinations,
                selectedKey = navigator.selectedKey,
                onSelect = { navigator.select(it.key) },
            )
        }
    }
}

/** 自绘顶栏：标题列（左）+ 状态胶囊（右），消费状态栏 insets。 */
@Composable
private fun ShieldTopBar(levelLabel: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .windowInsetsPadding(WindowInsets.statusBars)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = "ABYSS VIRUS GUARD · GEN-20",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(
                text = "病毒拦截",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        StatusPill(
            text = levelLabel + "防护已开启",
            tone = PillTone.EMERALD,
            leading = { PulsingDot() },
        )
    }
}

/** 脉冲圆点：主色 8dp 圆，透明度 0.4 ↔ 1.0 无限往返。 */
@Composable
private fun PulsingDot() {
    val transition = rememberInfiniteTransition(label = "pulse")
    val pulseAlpha by transition.animateFloat(
        initialValue = 0.4f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(durationMillis = 1_200), RepeatMode.Reverse),
        label = "pulseAlpha",
    )
    Box(
        modifier = Modifier
            .size(8.dp)
            .graphicsLayer { alpha = pulseAlpha }
            .background(MaterialTheme.colorScheme.primary, shape = CircleShape),
    )
}


/**
 * 一次性消息宿主：顶部悬浮的液态玻璃胶囊，3 秒自动消退（Snackbar 语义，零依赖）。
 */
@Composable
private fun ShieldMessageHost(message: UiMessage?, onConsume: () -> Unit, modifier: Modifier = Modifier) {
    AnimatedVisibility(
        visible = message != null,
        modifier = modifier
            .windowInsetsPadding(WindowInsets.statusBars)
            .padding(top = 8.dp, start = 16.dp, end = 16.dp),
        enter = fadeIn(tween(220)) + slideInVertically { -it / 2 },
        exit = fadeOut(tween(180)) + slideOutVertically { -it / 2 },
    ) {
        val current = message ?: return@AnimatedVisibility
        LaunchedEffect(current) {
            delay(3_000)
            onConsume()
        }
        LiquidGlassBox(shape = RoundedCornerShape(20.dp), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)) {
            Column {
                Text(current.text, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
                current.detail?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
