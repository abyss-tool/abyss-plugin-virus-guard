package com.abyss.plugin.virusguard.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext

/**
 * 统一病毒拦截插件的 Material 3 主题（拦截页与应急悬浮窗共用同一入口，视觉一体）。
 *
 * 三个 M3 主题槽位（`MaterialTheme` 的 colorScheme / typography / shapes）全部显式配置：
 *  - 颜色：[dynamicColor] 为 true 且 Android 12+ 时走 Material You 动态配色（从壁纸取色）；
 *    否则回落到 Material Theme Builder 基线方案（[BaselineLight] / [BaselineDark]）；
 *  - 排版：[VirusGuardTypography]（M3 Type scale）；
 *  - 形状：[VirusGuardShapes]（M3 Shape scale）。
 *
 * 动效：不覆盖 MaterialTheme 的 motion 方案，使用 M3 默认（标准 / 强调曲线）；
 * 页面级过渡见 `GuardApp`（AnimatedContent + fade-through 语义）。
 */
@Composable
fun VirusGuardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> BaselineDark
        else -> BaselineLight
    }
    MaterialTheme(
        colorScheme = colorScheme,
        typography = VirusGuardTypography,
        shapes = VirusGuardShapes,
        content = content,
    )
}
