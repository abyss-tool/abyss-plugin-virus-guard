package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.ui.components.EmptyState
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.SectionHeader
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding

/** 扫描页（真实实现见后续提交：本文件由状态层接线替换占位）。 */
@Composable
fun ScanScreen(actions: ShieldActions, onNavigate: (String) -> Unit) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        SectionHeader(overline = "Deep scan", title = "应用扫描")
        GlassCard {
            EmptyState(
                icon = Icons.Outlined.Radar,
                title = "扫描引擎就绪",
                message = "十引擎判定管线已加载：${actions.ui.value.engineCount} 个引擎待命。",
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
        }
    }
}
