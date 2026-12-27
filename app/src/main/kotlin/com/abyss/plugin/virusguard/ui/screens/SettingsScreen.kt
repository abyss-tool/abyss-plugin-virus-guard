package com.abyss.plugin.virusguard.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.guard.GuardSelfProtect
import com.abyss.plugin.virusguard.guard.GuardSettings
import com.abyss.plugin.virusguard.ui.GuardController
import com.abyss.plugin.virusguard.ui.GuardUiState
import com.abyss.plugin.virusguard.ui.components.GuardIcons
import com.abyss.plugin.virusguard.ui.components.InfoCard
import com.abyss.plugin.virusguard.ui.components.SectionTitle
import kotlin.math.roundToInt

/**
 * 设置页（M3：ListItem + Switch / SingleChoiceSegmentedButtonRow / Slider / OutlinedTextField /
 * FilterChip / AlertDialog）。
 */
@Composable
fun SettingsScreen(state: GuardUiState, controller: GuardController) {
    val engine = state.engine
    val prefs = state.prefs
    var showAutoDisposalDialog by remember { mutableStateOf(false) }
    var editingApiKey by remember { mutableStateOf(false) }
    var apiKeyDraft by remember { mutableStateOf("") }

    // 规则包导入：一次多选 .json 与同名 .minisig —— 两段都到位才验签（缺签名整包拒绝）
    val pickPack = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val jsonUri = uris.firstOrNull { !it.toString().endsWith(".minisig") }
        val sigUri = uris.firstOrNull { it.toString().endsWith(".minisig") }
        if (jsonUri == null || sigUri == null) {
            controller.showMessage("请同时选中规则包 .json 与它的 .minisig 签名文件", isError = true)
        } else {
            val name = jsonUri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null } ?: "rulepack.json"
            val bytes = runCatching { controller.readBytes(jsonUri) }.getOrDefault(ByteArray(0))
            val sig = runCatching { controller.readText(sigUri) }.getOrDefault("")
            controller.importRulePack(name, bytes, sig)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item { SectionTitle("防护档位") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(vertical = 8.dp)) {
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
                        ProtectionLevel.entries.forEachIndexed { index, level ->
                            SegmentedButton(
                                selected = engine.protectionLevel == level,
                                onClick = { controller.setProtectionLevel(level) },
                                shape = SegmentedButtonDefaults.itemShape(index = index, count = ProtectionLevel.entries.size),
                            ) { Text(level.label, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        }
                    }
                    Text(
                        engine.protectionLevel.desc,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                    )
                }
            }
        }

        item { SectionTitle("实时防护") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column {
                    ToggleRow("自动检查与拦截", if (prefs.autoGuard) "守护服务运行中 · 开机自愈" else "关闭 —— 不后台常驻", prefs.autoGuard) { controller.setAutoGuard(it) }
                    ToggleRow("安装事件扫描", "新装 / 更新应用后立即裁决并提示", engine.scanOnInstall) { on -> controller.updateEngine { it.copy(scanOnInstall = on) } }
                    ToggleRow("行为监控", "采集无障碍 / 设备管理器 / 隐藏图标等运行态信号", engine.behaviorMonitor) { on -> controller.updateEngine { it.copy(behaviorMonitor = on) } }
                    ToggleRow("通知提示", "判定结果以系统通知提示", engine.notify) { on -> controller.updateEngine { it.copy(notify = on) } }
                }
            }
        }

        item { SectionTitle("自动处置档（默认关闭）") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column {
                    ToggleRow(
                        "允许自动处置",
                        if (engine.autoDisposal) "封锁档 + 四条件齐备时允许 L2 卸载（卸载前必留快照与恢复码）" else "默认关闭 —— 任何判定都不自动卸载",
                        engine.autoDisposal,
                    ) { on ->
                        if (on) showAutoDisposalDialog = true else controller.updateEngine { it.copy(autoDisposal = false) }
                    }
                }
            }
        }

        item { SectionTitle("云情报（只传哈希 · 默认关闭）") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column {
                    ToggleRow("VirusTotal 云查毒", if (engine.cloudIntel) "已开启：只外传 SHA-256，令牌桶 4 次/分钟 + 熔断 + 缓存" else "关闭：判定只依赖本地信号", engine.cloudIntel) { on ->
                        controller.updateEngine { it.copy(cloudIntel = on) }
                    }
                    ListItem(
                        headlineContent = { Text("API Key", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = { Text(if (controller.hasCloudApiKey()) "已配置（仅存本应用私有存储）" else "未配置 —— 开启云查毒前需填写", style = MaterialTheme.typography.bodySmall) },
                        trailingContent = { TextButton(onClick = { editingApiKey = true }) { Text(if (controller.hasCloudApiKey()) "更换" else "填写") } },
                    )
                }
            }
        }

        item { SectionTitle("锁屏自救 · 快捷触发") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(vertical = 8.dp)) {
                    ToggleRow("连击音量键", "快速连按音量键唤出应急面板（锁屏 / 被病毒遮罩时仍有效）", prefs.triggerEnabled) { controller.setTriggerEnabled(it) }
                    ListItem(
                        headlineContent = { Text("连击次数：${prefs.triggerClicks} 下", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = {
                            Slider(
                                value = prefs.triggerClicks.toFloat(),
                                onValueChange = { controller.setTriggerClicks(it.roundToInt()) },
                                valueRange = 2f..10f,
                                steps = 7,
                            )
                        },
                    )
                    ListItem(
                        headlineContent = { Text("识别时间窗：${prefs.triggerWindowMs} 毫秒", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = {
                            Slider(
                                value = prefs.triggerWindowMs.toFloat(),
                                onValueChange = { controller.setTriggerWindowMs(it.roundToInt()) },
                                valueRange = 1000f..6000f,
                                steps = 4,
                            )
                        },
                    )
                    Text("触发后默认动作", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp))
                    Spacer(Modifier.height(6.dp))
                    Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(GuardSettings.ACTION_CONFIRM to "弹窗确认", GuardSettings.ACTION_STOP to "立即强停", GuardSettings.ACTION_PURGE to "立即卸载清理").forEach { (key, label) ->
                            FilterChip(selected = prefs.defaultAction == key, onClick = { controller.setDefaultAction(key) }, label = { Text(label) })
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                }
            }
        }

        item { SectionTitle("自保护") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column {
                    ToggleRow("自保护", "被强杀后自动回拉前台守护（让病毒杀不掉护盾）", prefs.selfProtect) { on -> controller.setSelfProtect(on) }
                    Text("自保护档位", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp))
                    Spacer(Modifier.height(6.dp))
                    Row(Modifier.padding(horizontal = 16.dp, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(selected = prefs.selfProtectLevel == GuardSelfProtect.LEVEL_STANDARD, onClick = { controller.setSelfProtect(true, GuardSelfProtect.LEVEL_STANDARD) }, label = { Text("标准") })
                        FilterChip(selected = prefs.selfProtectLevel == GuardSelfProtect.LEVEL_MAXIMUM, onClick = { controller.setSelfProtect(true, GuardSelfProtect.LEVEL_MAXIMUM) }, label = { Text("极限") })
                    }
                    InfoCard(
                        title = "自保护边界",
                        body = "极限档叠加 周期自愈 + 闹钟兜底 + 多广播自愈 + 跨进程守卫；系统级强制停止后 Android 禁止自启，免 Root 无法突破",
                        icon = GuardIcons.ShieldWarning,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        item { SectionTitle("悬浮窗与白名单") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column {
                    ListItem(
                        headlineContent = { Text("显示在其他应用上层", style = MaterialTheme.typography.titleSmall) },
                        supportingContent = { Text("应急面板是系统级悬浮窗（TYPE_APPLICATION_OVERLAY），需要此权限", style = MaterialTheme.typography.bodySmall) },
                        trailingContent = { FilledTonalButton(onClick = { controller.requestOverlayPermission() }) { Text("去开启") } },
                    )
                    HorizontalDividerSafe()
                    if (prefs.packageWhitelist.isEmpty()) {
                        Text("白名单为空 —— 扫描结果里可一键加白（永不处置）", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                    } else {
                        prefs.packageWhitelist.sorted().forEach { pkg ->
                            ListItem(
                                headlineContent = { Text(pkg, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                trailingContent = { TextButton(onClick = { controller.untrustPackage(pkg) }) { Text("移出") } },
                            )
                        }
                    }
                }
            }
        }

        item { SectionTitle("特征库与规则包") }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("已装载特征 ${state.signatureEntries} 条 · 状态 ${state.signatureFreshness.name}", style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "规则包（abyss-rulepack-v1）经 minisign（Ed25519）验签后合并进判定；验签失败整包拒绝、绝不部分应用。内置种子随 APK 签名受信。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    FilledTonalButton(onClick = { pickPack.launch(arrayOf("*/*")) }) {
                        Icon(GuardIcons.Receipt, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("导入规则包（多选 .json + .minisig）")
                    }
                    if (state.rejectedPacks.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        state.rejectedPacks.forEach { (name, why) ->
                            Text("· $name 被拒：$why", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }

        item {
            InfoCard(
                title = "隐私边界",
                body = "判定与审计只落本地；云查毒默认关闭、开启后只外传 SHA-256；跨 APK 桥只认深渊工具主壳签名（调用方签名 pin + 一次性 SessionGrant）。",
                icon = GuardIcons.ShieldCheck,
            )
        }
    }

    if (showAutoDisposalDialog) {
        AlertDialog(
            onDismissRequest = { showAutoDisposalDialog = false },
            icon = { Icon(GuardIcons.Warning, contentDescription = null) },
            title = { Text("开启自动处置档？") },
            text = {
                Text("仅「封锁」档且四条件齐备（决定性证据命中 + 候选唯一 + 白名单未命中 + 已留 APK 快照与恢复码）时才会卸载；卸载后 24 小时内凭恢复码可撤回。默认档绝无任何自动卸载路径。")
            },
            confirmButton = {
                TextButton(onClick = {
                    controller.updateEngine { it.copy(autoDisposal = true, protectionLevel = ProtectionLevel.LOCKDOWN) }
                    showAutoDisposalDialog = false
                }) { Text("开启并切到封锁档") }
            },
            dismissButton = { TextButton(onClick = { showAutoDisposalDialog = false }) { Text("取消") } },
        )
    }

    if (editingApiKey) {
        AlertDialog(
            onDismissRequest = { editingApiKey = false },
            title = { Text("VirusTotal API Key") },
            text = {
                OutlinedTextField(value = apiKeyDraft, onValueChange = { apiKeyDraft = it }, singleLine = true, label = { Text("API Key") })
            },
            confirmButton = {
                TextButton(onClick = {
                    controller.setCloudApiKey(apiKeyDraft)
                    editingApiKey = false
                    apiKeyDraft = ""
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = {
                    controller.setCloudApiKey(null)
                    editingApiKey = false
                }) { Text("清除") }
            },
        )
    }
}

@Composable
private fun ToggleRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(
        headlineContent = { Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Medium) },
        supportingContent = { Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) },
        trailingContent = { Switch(checked = checked, onCheckedChange = onChange) },
    )
}

@Composable
private fun HorizontalDividerSafe() {
    androidx.compose.material3.HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
}
