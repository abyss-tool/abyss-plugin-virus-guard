package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.ui.components.EmptyState
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.SectionHeader

/**
 * 五个主页面的占位实现（Task 3-a UI 底座）。
 *
 * 纯展示：仅「分节标题 + 玻璃卡片（说明文案 + 空态）」，不含任何交互；
 * 真实屏幕（状态层接线、扫描动画、事件列表等）在后续任务逐个替换，
 * 函数签名保持无参 [Composable]，方便 ShieldApp 的 AnimatedContent 直接切换。
 */

/** 防护总览（默认首页）。 */
@Composable
fun DashboardScreen() {
    PlaceholderScreen(
        overline = "Live threat intel",
        title = "防护总览",
        description = "实时防护态势、今日扫描与拦截计数将在这里呈现。当前为 Gen-20 UI 底座占位，数据随状态层接线后填入。",
        icon = Icons.Outlined.Shield,
        emptyTitle = "暂无实时数据",
        emptyMessage = "接入判定管线后，这里会显示最新的安装事件与信任结论。",
    )
}

/** 扫描页。 */
@Composable
fun ScanScreen() {
    PlaceholderScreen(
        overline = "Deep scan",
        title = "应用扫描",
        description = "已安装应用逐个体检、签名库比对与云查询（默认关闭、只传哈希）将在这里发起。当前为占位页。",
        icon = Icons.Outlined.Radar,
        emptyTitle = "尚未开始扫描",
        emptyMessage = "扫描入口与进度环将在后续任务接入。",
    )
}

/** 拦截 / 事件页。 */
@Composable
fun EventsScreen() {
    PlaceholderScreen(
        overline = "Interception log",
        title = "拦截记录",
        description = "安装事件的判定结论（信任 / 提示 / 需人工确认）与处置记录将在这里列出。当前为占位页。",
        icon = Icons.Outlined.BugReport,
        emptyTitle = "暂无拦截记录",
        emptyMessage = "有新的安装事件时，这里会出现带判定结论的记录卡片。",
    )
}

/** 引擎页。 */
@Composable
fun EngineScreen() {
    PlaceholderScreen(
        overline = "Engine status",
        title = "判定引擎",
        description = "规则集版本、签名库状态、引擎负载与补丁通道更新将在这里展示。当前为占位页。",
        icon = Icons.Outlined.Memory,
        emptyTitle = "引擎状态待接入",
        emptyMessage = "规则集与签名库信息将随补丁通道（abyss-patch-v1）接线后显示。",
    )
}

/** 设置页。 */
@Composable
fun SettingsScreen() {
    PlaceholderScreen(
        overline = "Preferences",
        title = "设置",
        description = "默认只提示策略、白名单管理、云查询开关与通知偏好将在这里配置。当前为占位页。",
        icon = Icons.Outlined.Settings,
        emptyTitle = "设置项待接入",
        emptyMessage = "所有偏好都遵循「默认只提示、绝不静默处置」的插件纪律。",
    )
}

/** 占位页统一骨架：分节标题 + 玻璃卡片（说明 + 空态）。 */
@Composable
private fun PlaceholderScreen(
    overline: String,
    title: String,
    description: String,
    icon: ImageVector,
    emptyTitle: String,
    emptyMessage: String,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp),
    ) {
        SectionHeader(overline = overline, title = title)
        Spacer(Modifier.height(12.dp))
        GlassCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = description,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            EmptyState(icon = icon, title = emptyTitle, message = emptyMessage)
        }
    }
}
