package com.abyss.plugin.virusguard.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Shapes
import androidx.compose.ui.unit.dp

/**
 * Material 3 形状阶梯（m3.material.io「形状」· Shape scale）：角半径从 extraSmall 4dp 到
 * extraLarge 28dp，组件按语义取档（卡片 large / 对话框 extraLarge / 芯片 medium / 文本框 extraSmall）。
 */
val VirusGuardShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(28.dp),
)
