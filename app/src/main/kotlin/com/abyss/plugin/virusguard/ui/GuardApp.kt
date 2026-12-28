package com.abyss.plugin.virusguard.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.ui.components.GuardIcons
import com.abyss.plugin.virusguard.ui.screens.DashboardScreen
import com.abyss.plugin.virusguard.ui.screens.EventsScreen
import com.abyss.plugin.virusguard.ui.screens.ScanScreen
import com.abyss.plugin.virusguard.ui.screens.SettingsScreen

private enum class Destination(val label: String, val icon: ImageVector) {
    DASHBOARD("概览", Icons.Filled.Home),
    SCAN("扫描", GuardIcons.Search),
    EVENTS("事件", GuardIcons.Receipt),
    SETTINGS("设置", GuardIcons.Settings),
}

/**
 * 拦截页骨架（M3）：`Scaffold` + `NavigationBar`（底部导航）+ `AnimatedContent`
 * （目的地切换走 fade-through：M3「淡入淡出」转场语义，时长与缓动用 M3 强调曲线）。
 * 全局反馈经 `SnackbarHost`。
 */
@Composable
fun GuardApp(controller: GuardController) {
    val state by controller.state.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    var current by remember { mutableStateOf(Destination.DASHBOARD) }

    LaunchedEffect(state.message) {
        val msg = state.message ?: return@LaunchedEffect
        snackbar.showSnackbar(msg)
        controller.consumeMessage()
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            NavigationBar {
                Destination.entries.forEach { d ->
                    NavigationBarItem(
                        selected = current == d,
                        onClick = { current = d },
                        icon = { Icon(d.icon, contentDescription = d.label) },
                        label = { Text(d.label) },
                    )
                }
            }
        },
    ) { padding ->
        androidx.compose.foundation.layout.Column(
            modifier = Modifier.fillMaxSize().padding(padding),
        ) {
            // N-APR-001 · 外观同步状态条（三态诚实展示：已同步 / 同步中 /
            // 未跟随 + 错误码；与 AbyssAppearanceTheme 同一客户端实例）。
            com.abyss.plugin.virusguard.appearance.AppearanceStatusChip(
                client = com.abyss.plugin.virusguard.appearance.AppearanceClientHub.shared,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            )
            AnimatedContent(
                targetState = current,
                modifier = Modifier.weight(1f).fillMaxSize(),
                transitionSpec = {
                    (fadeIn(tween(220)) + slideIntoContainer(AnimatedContentTransitionScope.SlideDirection.Start, tween(300)))
                        .togetherWith(fadeOut(tween(90)))
                },
                label = "guard-nav",
            ) { dest ->
                when (dest) {
                    Destination.DASHBOARD -> DashboardScreen(state, controller) { id ->
                        current = Destination.entries.firstOrNull { it.name.equals(id, ignoreCase = true) } ?: Destination.DASHBOARD
                    }
                    Destination.SCAN -> ScanScreen(state, controller)
                    Destination.EVENTS -> EventsScreen(state, controller)
                    Destination.SETTINGS -> SettingsScreen(state, controller)
                }
            }
        }
    }
}

/** 页面标题（M3 TopAppBar 的标题语义；各页首行复用）。 */
@Composable
fun GuardPageTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        style = MaterialTheme.typography.headlineSmall,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurface,
        modifier = modifier,
    )
}
