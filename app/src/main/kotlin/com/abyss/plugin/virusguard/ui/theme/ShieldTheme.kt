package com.abyss.plugin.virusguard.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Surface
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Gen-20「病毒拦截」深色主题（Task 3-a UI 底座）。
 *
 * 设计取向：深墨绿底 + 祖母绿主色 + 青绿次色 + 琥珀第三色，全部走 Material 3
 * 色彩角色（darkColorScheme 唯一一套 —— 插件只做深色，不提供浅色分支，
 * 液态玻璃材质的透明度叠加也只针对深底调校）。字体使用系统默认字族，
 * 不引入字体资源（APK 体积纪律）。
 */

/** 深色 M3 配色（玻璃层叠底的唯一事实源）。 */
private val ShieldColorScheme = darkColorScheme(
    primary = Color(0xFF34D399),
    onPrimary = Color(0xFF003822),
    primaryContainer = Color(0xFF00513A),
    onPrimaryContainer = Color(0xFF7CF6C8),
    secondary = Color(0xFF5EEAD4),
    onSecondary = Color(0xFF003731),
    secondaryContainer = Color(0xFF00504A),
    onSecondaryContainer = Color(0xFF7BF6E6),
    tertiary = Color(0xFFF5BD4F),
    onTertiary = Color(0xFF402D00),
    tertiaryContainer = Color(0xFF5B4300),
    onTertiaryContainer = Color(0xFFFFDFA0),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Color(0xFF0D1211),
    onBackground = Color(0xFFE0E4E1),
    surface = Color(0xFF0D1211),
    onSurface = Color(0xFFE0E4E1),
    surfaceVariant = Color(0xFF2E3534),
    onSurfaceVariant = Color(0xFFBFC9C3),
    surfaceTint = Color(0xFF34D399),
    surfaceBright = Color(0xFF353B3A),
    surfaceDim = Color(0xFF0D1211),
    surfaceContainerLowest = Color(0xFF080C0B),
    surfaceContainerLow = Color(0xFF141A19),
    surfaceContainer = Color(0xFF191F1E),
    surfaceContainerHigh = Color(0xFF232A29),
    surfaceContainerHighest = Color(0xFF2E3534),
    inverseSurface = Color(0xFFE0E4E1),
    inverseOnSurface = Color(0xFF2B3230),
    inversePrimary = Color(0xFF006C4C),
    outline = Color(0xFF89938D),
    outlineVariant = Color(0xFF3F4946),
    scrim = Color.Black,
)

/** M3 类型阶（字重/行高/字距按规格逐项钉死，单位 sp）。 */
private val ShieldTypography = Typography(
    displaySmall = TextStyle(fontWeight = FontWeight.Bold, fontSize = 36.sp, lineHeight = 40.sp),
    headlineMedium = TextStyle(fontWeight = FontWeight.Bold, fontSize = 28.sp, lineHeight = 36.sp),
    headlineSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 24.sp, lineHeight = 32.sp),
    titleLarge = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 20.sp, lineHeight = 28.sp),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 24.sp,
        letterSpacing = 0.15.sp,
    ),
    titleSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp,
    ),
    bodyLarge = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp,
        letterSpacing = 0.5.sp,
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.25.sp,
    ),
    bodySmall = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.4.sp,
    ),
    labelLarge = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp,
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.5.sp,
    ),
    labelSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.45.sp,
    ),
)

/** 形状阶：玻璃容器偏大圆角（32dp 导航条 / 24dp 卡片 / 16dp 瓦片）。 */
private val ShieldShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

/**
 * 根主题：注入 M3 色彩/字阶/形状，并以 background 色铺底 [Surface]。
 * 所有屏幕与 Preview 都必须包裹在本主题内。
 */
@Composable
fun ShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = ShieldColorScheme,
        typography = ShieldTypography,
        shapes = ShieldShapes,
    ) {
        Surface(color = MaterialTheme.colorScheme.background, content = content)
    }
}

/**
 * 语义色令牌（M3 色彩角色之外的少量直用色）。
 *
 * 玻璃高光、判定结论着色、图表强调等场景直接取用；常规容器/文字仍走
 * [MaterialTheme.colorScheme] 的角色，避免两套色彩事实源漂移。
 */
object ShieldTokens {
    /** 祖母绿（主强调）。 */
    val emerald: Color = Color(0xFF34D399)

    /** 青绿（次强调 / 环境光）。 */
    val teal: Color = Color(0xFF5EEAD4)

    /** 琥珀（警示 / 可疑）。 */
    val amber: Color = Color(0xFFFBBF24)

    /** 玫红（危险 / 恶意）。 */
    val red: Color = Color(0xFFFB7185)

    /** 锌灰（未知 / 中性）。 */
    val zinc: Color = Color(0xFFA1AAAF)

    /** 玻璃高光/描边基色。 */
    val specular: Color = Color.White

    /**
     * 判定结论 → 强调色。
     *
     * 同时接受 UI 结论词（CLEAN / SUSPICIOUS / MALICIOUS）与判定管线的
     * [com.abyss.plugin.virusguard.verdict.VerdictEngine.Verdict] 枚举名
     * （TRUSTED / NOTIFY / REVIEW），未知值一律回落锌灰，绝不臆造着色。
     */
    fun verdictAccent(verdict: String): Color = when (verdict.trim().uppercase()) {
        "CLEAN", "TRUSTED" -> emerald
        "SUSPICIOUS", "NOTIFY" -> amber
        "MALICIOUS", "REVIEW" -> red
        else -> zinc
    }
}

/**
 * 一组强调色：[primary] 用于文字/描边/进度，[soft] 为同色 16% 透明度，
 * 用于指示器底、徽标容器等需要大面积低对比着色的场景。
 */
data class Accent(val primary: Color, val soft: Color)

/** 把任意颜色升为强调色对（soft = 16% 透明度）。 */
fun Color.asAccent(): Accent = Accent(primary = this, soft = copy(alpha = 0.16f))

/** 判定结论 → 强调色对（见 [ShieldTokens.verdictAccent]）。 */
fun verdictAccentPair(verdict: String): Accent = ShieldTokens.verdictAccent(verdict).asAccent()
