package com.abyss.plugin.virusguard.ui.glass

import android.graphics.RenderEffect
import android.graphics.Shader
import android.os.Build
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.StartOffset
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.asComposeRenderEffect
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/**
 * 自研「液态玻璃」材质（Task 3-a，零第三方库 —— CI 禁用 com.kyant.backdrop）。
 *
 * 结构分两层：
 *  - [AmbientBackdrop]：根层环境光背景。三团大半径径向渐变（祖母绿左上 /
 *    青绿右侧 / 琥珀底部）在深墨绿底上以 18–26s 周期缓慢漂移（±20dp），
 *    整个应用只绘制一次；
 *  - [LiquidGlassBox]：玻璃容器。按序叠加「模糊环境光层 → 轻微白色调 →
 *    镜面描边 → 顶部高光 → 内容」，API 31+ 用 RenderEffect 做真实模糊，
 *    低版本回退为更不透明的半透明填充。
 *
 * 环境光层用同一套 [drawAmbientOrbs] 绘制，玻璃层内以放大比例重绘一份，
 * 这样模糊采样到的色相与根背景一致，视觉上像「隔着玻璃看到背后」。
 */

/** 环境光漂移幅度（dp）。 */
private val AmbientDrift = 20.dp

/** 玻璃层内环境光重绘的放大倍率（模拟近距离折射采样）。 */
private const val GlassSampleScale = 1.6f

/**
 * 应用级环境光背景：深色底 + 三团缓慢漂移的径向渐变。
 * 应放在根布局最底层（只绘制一次），所有玻璃容器都叠在其上。
 */
@Composable
fun AmbientBackdrop(modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "ambient")
    // 三团光斑各自独立的 x/y 相位与周期（18–26s），彼此错峰避免同步呼吸
    val emeraldX by transition.animateFloat(
        initialValue = -1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(18_000, easing = LinearEasing), RepeatMode.Reverse),
        label = "orbEmeraldX",
    )
    val emeraldY by transition.animateFloat(
        initialValue = -1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween(22_000, easing = LinearEasing),
            RepeatMode.Reverse,
            initialStartOffset = StartOffset(4_000),
        ),
        label = "orbEmeraldY",
    )
    val tealX by transition.animateFloat(
        initialValue = -1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween(26_000, easing = LinearEasing),
            RepeatMode.Reverse,
            initialStartOffset = StartOffset(9_000),
        ),
        label = "orbTealX",
    )
    val tealY by transition.animateFloat(
        initialValue = -1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween(20_000, easing = LinearEasing),
            RepeatMode.Reverse,
            initialStartOffset = StartOffset(2_000),
        ),
        label = "orbTealY",
    )
    val amberX by transition.animateFloat(
        initialValue = -1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween(24_000, easing = LinearEasing),
            RepeatMode.Reverse,
            initialStartOffset = StartOffset(6_000),
        ),
        label = "orbAmberX",
    )
    val amberY by transition.animateFloat(
        initialValue = -1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(19_000, easing = LinearEasing), RepeatMode.Reverse),
        label = "orbAmberY",
    )
    val driftPx = with(LocalDensity.current) { AmbientDrift.toPx() }

    Box(modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Canvas(Modifier.fillMaxSize()) {
            drawAmbientOrbs(
                drift = listOf(
                    Offset(emeraldX, emeraldY) * driftPx,
                    Offset(tealX, tealY) * driftPx,
                    Offset(amberX, amberY) * driftPx,
                ),
            )
        }
    }
}

/**
 * 三团环境光斑（emerald 左上 / teal 右侧 / amber 底部）。
 *
 * @param drift 各光斑中心的附加偏移（px）
 * @param scale 整体放大倍率（玻璃层重绘时 > 1）
 * @param alpha 整体透明度系数（模糊层与非模糊层取不同强度）
 */
private fun DrawScope.drawAmbientOrbs(drift: List<Offset>, scale: Float = 1f, alpha: Float = 1f) {
    val long = maxOf(size.width, size.height)
    scale(scale, scale, pivot = center) {
        drawOrb(
            color = ShieldTokens.emerald,
            alpha = 0.40f * alpha,
            radius = long * 0.85f,
            center = Offset(size.width * 0.12f, size.height * 0.06f) + drift[0],
        )
        drawOrb(
            color = ShieldTokens.teal,
            alpha = 0.24f * alpha,
            radius = long * 0.70f,
            center = Offset(size.width * 0.95f, size.height * 0.40f) + drift[1],
        )
        drawOrb(
            color = ShieldTokens.amber,
            alpha = 0.13f * alpha,
            radius = long * 0.60f,
            center = Offset(size.width * 0.55f, size.height * 1.02f) + drift[2],
        )
    }
}

/** 单团径向渐变光斑：中心 alpha → 35% alpha → 透明。 */
private fun DrawScope.drawOrb(color: Color, alpha: Float, radius: Float, center: Offset) {
    drawRect(
        brush = Brush.radialGradient(
            colors = listOf(
                color.copy(alpha = alpha),
                color.copy(alpha = alpha * 0.35f),
                Color.Transparent,
            ),
            center = center,
            radius = radius,
        ),
    )
}

/**
 * 液态玻璃容器（非交互；点击语义由调用方的 Modifier 或 [LiquidGlassFAB] 承担）。
 *
 * 图层顺序（全部在 [shape] 裁剪内）：
 *  1. 背景模糊层 —— 放大重绘环境光，API 31+ 叠 RenderEffect 高斯模糊；
 *     低版本改为更不透明的底色填充，保证可读性；
 *  2. 白色调层 —— 10% → 3% → 7% 线性渐变，模拟玻璃体厚度；
 *  3. 镜面描边 —— 1dp，白 22% → 6%；
 *  4. 顶部高光 —— 白 18% → 透明的竖向渐变；
 *  5. 内容，内边距由 [contentPadding] 控制。
 *
 * 阴影（16dp，黑色环境光/点光）在裁剪前应用，不随圆角被切掉。
 */
@Composable
fun LiquidGlassBox(
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(32.dp),
    contentPadding: PaddingValues = PaddingValues(),
    content: @Composable BoxScope.() -> Unit,
) {
    val blurSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val baseFill = if (blurSupported) Color.Transparent else MaterialTheme.colorScheme.background.copy(alpha = 0.74f)
    Box(
        modifier = modifier
            .shadow(
                elevation = 16.dp,
                shape = shape,
                clip = false,
                ambientColor = Color.Black,
                spotColor = Color.Black,
            )
            .clip(shape),
        propagateMinConstraints = true,
    ) {
        // 1. 背景模糊层
        Box(
            Modifier
                .matchParentSize()
                .graphicsLayer {
                    compositingStrategy = CompositingStrategy.Offscreen
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        renderEffect = RenderEffect
                            .createBlurEffect(28f, 28f, Shader.TileMode.CLAMP)
                            .asComposeRenderEffect()
                    }
                }
                .drawBehind {
                    drawAmbientOrbs(
                        drift = listOf(Offset.Zero, Offset.Zero, Offset.Zero),
                        scale = GlassSampleScale,
                        alpha = if (blurSupported) 0.85f else 0.55f,
                    )
                },
        )
        // 低版本无模糊：用更不透明的底色压住背景，保证前景对比度
        if (!blurSupported) {
            Box(Modifier.matchParentSize().background(baseFill))
        }
        // 2. 白色调层
        Box(
            Modifier
                .matchParentSize()
                .background(
                    Brush.linearGradient(
                        listOf(
                            Color.White.copy(alpha = 0.10f),
                            Color.White.copy(alpha = 0.03f),
                            Color.White.copy(alpha = 0.07f),
                        ),
                    ),
                ),
        )
        // 3. 镜面描边
        Box(
            Modifier
                .matchParentSize()
                .border(
                    width = 1.dp,
                    brush = Brush.linearGradient(
                        listOf(Color.White.copy(alpha = 0.22f), Color.White.copy(alpha = 0.06f)),
                    ),
                    shape = shape,
                ),
        )
        // 4. 顶部高光
        Box(
            Modifier
                .matchParentSize()
                .drawBehind {
                    drawRect(
                        brush = Brush.verticalGradient(
                            0f to Color.White.copy(alpha = 0.18f),
                            1f to Color.Transparent,
                            startY = 0f,
                            endY = size.height * 0.32f,
                        ),
                    )
                },
        )
        // 5. 内容
        Box(Modifier.padding(contentPadding), content = content)
    }
}

/**
 * 轻量玻璃芯片：白色 6% 填充 + 1dp 白 10% 描边，不带模糊。
 * 用于状态标签、元信息等小面积元素（配合 [androidx.compose.material3.Text] 使用）。
 */
@Composable
fun Modifier.glassChip(shape: Shape = RoundedCornerShape(50)): Modifier = this
    .clip(shape)
    .drawBehind { drawRect(Color.White.copy(alpha = 0.06f)) }
    .border(1.dp, Color.White.copy(alpha = 0.10f), shape)

/**
 * 56dp 圆形玻璃浮动按钮。
 *
 * - 触感反馈：点击时 [HapticFeedbackType.LongPress]；
 * - 触控目标：容器固定 56dp（≥ 48dp 无障碍下限），外层 modifier 可再扩大热区；
 * - 按压缩放：1f → 0.94f（spring），无水波纹以保持玻璃纯净。
 */
@Composable
fun LiquidGlassFAB(
    onClick: () -> Unit,
    icon: ImageVector,
    contentDescription: String,
    modifier: Modifier = Modifier,
) {
    val haptics = LocalHapticFeedback.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.94f else 1f,
        animationSpec = spring(dampingRatio = 0.55f, stiffness = Spring.StiffnessMedium),
        label = "fabPress",
    )
    LiquidGlassBox(
        modifier = modifier
            .size(56.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(CircleShape)
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                role = Role.Button,
                onClickLabel = contentDescription,
            ) {
                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                onClick()
            },
        shape = CircleShape,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier
                .align(Alignment.Center)
                .size(24.dp),
        )
    }
}
