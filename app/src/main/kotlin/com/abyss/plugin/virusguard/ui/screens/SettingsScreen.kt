package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Insights
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.abyss.plugin.virusguard.data.SettingsState
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.ui.components.EmptyState
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.components.SectionHeader
import com.abyss.plugin.virusguard.ui.components.StatusPill
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinationKeys
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/**
 * 防护设置（Task 3-b）。
 *
 * 防护档位（单选卡片）→ 六项开关（同一张卡内）→ 信任名单（只移除，不在此添加：
 * 加入白名单的唯一入口是拦截记录里的「放行并信任」）→ 关于（版本 / 引擎数 / 纪律 / 信任锚）。
 * 所有写入都经 [ShieldActions] 落盘后刷新，页面不自持副本状态。
 */
@Composable
fun SettingsScreen(actions: ShieldActions, onNavigate: (String) -> Unit) {
    val ui by actions.ui.collectAsStateWithLifecycle()
    val settings = ui.settings
    val versionName = rememberPluginVersion()

    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        SectionHeader(
            overline = "Protection level",
            title = "防护档位",
            trailing = { StatusPill(text = "${settings.protectionLevel.label}防护", tone = PillTone.EMERALD) },
        )
        Spacer(Modifier.height(12.dp))
        ProtectionLevel.entries.forEachIndexed { index, level ->
            if (index > 0) Spacer(Modifier.height(10.dp))
            LevelCard(
                level = level,
                selected = settings.protectionLevel == level,
                onClick = { actions.setProtectionLevel(level) },
            )
        }

        Spacer(Modifier.height(20.dp))
        SwitchGroup(settings = settings, actions = actions)

        Spacer(Modifier.height(24.dp))
        SectionHeader(
            overline = "Whitelist",
            title = "信任名单",
            trailing = { StatusPill(text = "${ui.whitelist.size} 项", tone = PillTone.ZINC) },
        )
        Spacer(Modifier.height(12.dp))
        WhitelistSection(whitelist = ui.whitelist, actions = actions, onOpenEvents = { onNavigate(ShieldDestinationKeys.EVENTS) })

        Spacer(Modifier.height(24.dp))
        SectionHeader(overline = "About", title = "关于")
        Spacer(Modifier.height(12.dp))
        AboutCard(engineCount = ui.engineCount, versionName = versionName)
    }
}

/* ── 防护档位 ────────────────────────────────────────────────────────────── */

/** 档位卡片（整卡可点 = 单选）：自绘单选圆环 + 名称 / 说明 + 选中描边与「当前」标签。 */
@Composable
private fun LevelCard(level: ProtectionLevel, selected: Boolean, onClick: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(24.dp)
    GlassCard(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (selected) Modifier.border(1.dp, scheme.primary, shape) else Modifier),
        onClick = onClick,
        contentPadding = PaddingValues(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(20.dp)
                    .border(2.dp, if (selected) scheme.primary else scheme.outline, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                if (selected) {
                    Box(Modifier.size(10.dp).background(scheme.primary, shape = CircleShape))
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = level.label,
                    style = MaterialTheme.typography.titleSmall,
                    color = scheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = level.desc,
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(8.dp))
            if (selected) {
                StatusPill(text = "当前", tone = PillTone.EMERALD)
            }
        }
    }
}

/* ── 开关组 ──────────────────────────────────────────────────────────────── */

/** 六项防护开关：行为画像 / 网页防护 / 威胁通知 / 开机自启 / 安装时扫描 / 云情报。 */
@Composable
private fun SwitchGroup(settings: SettingsState, actions: ShieldActions) {
    GlassCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 20.dp, vertical = 6.dp)) {
        SwitchRow(
            icon = Icons.Filled.Insights,
            title = "行为画像监测",
            desc = "行为原语覆盖已知滥用序列才定性",
            checked = settings.behaviorMonitor,
            onToggle = { v -> actions.updateSettings { it.copy(behaviorMonitor = v) } },
        )
        InsetDivider()
        SwitchRow(
            icon = Icons.Filled.Public,
            title = "网页防护",
            desc = "URL 词法特征离线判定，不发起网络请求",
            checked = settings.webProtection,
            onToggle = { v -> actions.updateSettings { it.copy(webProtection = v) } },
        )
        InsetDivider()
        SwitchRow(
            icon = Icons.Filled.Notifications,
            title = "威胁通知",
            desc = "判定落地后发出一条系统通知",
            checked = settings.notify,
            onToggle = { v -> actions.updateSettings { it.copy(notify = v) } },
        )
        InsetDivider()
        SwitchRow(
            icon = Icons.Filled.Refresh,
            title = "开机自启守护",
            desc = "开机后自动恢复守护进程",
            checked = settings.autoStartGuard,
            onToggle = { v -> actions.updateSettings { it.copy(autoStartGuard = v) } },
        )
        InsetDivider()
        SwitchRow(
            icon = Icons.Filled.GppGood,
            title = "安装时实时扫描",
            desc = "安装事件实时送入判定管线",
            checked = settings.scanOnInstall,
            onToggle = { v -> actions.updateSettings { it.copy(scanOnInstall = v) } },
        )
        InsetDivider()
        SwitchRow(
            icon = Icons.Filled.Cloud,
            title = "云情报（只传哈希）",
            desc = "默认关闭；只上传 SHA-256，限流 + 熔断",
            checked = settings.cloudIntel,
            onToggle = { v -> actions.updateSettings { it.copy(cloudIntel = v) } },
        )
    }
}

/** 单行开关：圆形图标底 + 名称 / 说明 + Switch（M3 Switch 自带 48dp 触控目标）。 */
@Composable
private fun SwitchRow(icon: ImageVector, title: String, desc: String, checked: Boolean, onToggle: (Boolean) -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .background(scheme.primaryContainer, shape = CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = scheme.onPrimaryContainer,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = scheme.onSurface,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = desc,
                style = MaterialTheme.typography.bodySmall,
                color = scheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = onToggle)
    }
}

@Composable
private fun InsetDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = 48.dp),
        thickness = 1.dp,
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
    )
}

/* ── 信任名单 ────────────────────────────────────────────────────────────── */

/** 信任名单：空态（可直达拦截记录）或逐行包名 + 「移出白名单」（移除是本页唯一的白名单写操作）。 */
@Composable
private fun WhitelistSection(whitelist: List<String>, actions: ShieldActions, onOpenEvents: () -> Unit) {
    if (whitelist.isEmpty()) {
        GlassCard(modifier = Modifier.fillMaxWidth()) {
            EmptyState(
                icon = Icons.Filled.VerifiedUser,
                title = "白名单为空",
                message = "在拦截记录中「放行并信任」即可加入",
                modifier = Modifier.fillMaxWidth(),
            )
            TextButton(
                onClick = onOpenEvents,
                modifier = Modifier.align(Alignment.CenterHorizontally),
            ) { Text("前往拦截记录") }
        }
        return
    }
    GlassCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp)) {
        whitelist.forEachIndexed { index, packageName ->
            if (index > 0) InsetDivider()
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .background(ShieldTokens.emerald.copy(alpha = 0.16f), shape = CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Filled.VerifiedUser,
                        contentDescription = null,
                        tint = ShieldTokens.emerald,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Text(
                    text = packageName,
                    style = MaterialTheme.typography.titleSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                IconButton(onClick = { actions.removeFromWhitelist(packageName) }) {
                    Icon(
                        imageVector = Icons.Filled.Close,
                        contentDescription = "移出白名单",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/* ── 关于 ────────────────────────────────────────────────────────────────── */

/** 关于卡：版本 / 引擎数 / 处置纪律 / 签名信任锚。 */
@Composable
private fun AboutCard(engineCount: Int, versionName: String) {
    val scheme = MaterialTheme.colorScheme
    val rows = listOf(
        "插件版本" to versionName,
        "判定引擎" to "$engineCount 个（十引擎 + RiskNet-20）",
        "处置纪律" to "任何档位都不会静默卸载（N-VIR-006）；封锁档最高强度为隔离冻结，可恢复。",
        "签名信任锚" to "补丁通道 Ed25519（与 CI 验签器同源）",
    )
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        rows.forEachIndexed { index, (label, value) ->
            if (index > 0) {
                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 12.dp),
                    thickness = 1.dp,
                    color = scheme.outlineVariant.copy(alpha = 0.6f),
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = scheme.primary,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                color = scheme.onSurface,
            )
        }
    }
}

/**
 * 读取自身 versionName（AGP 8.x 默认不生成 BuildConfig，本工程也未开启 buildFeatures.buildConfig；
 * 版本单一事实源仍是 plugin.json → versionName，这里从 PackageManager 读取同一值）。
 * Preview / 异常环境回落为「未知」，绝不抛出。
 */
@Suppress("DEPRECATION")
@Composable
private fun rememberPluginVersion(): String {
    val context = LocalContext.current
    return remember(context) {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
            .getOrNull()
            ?: "未知"
    }
}
