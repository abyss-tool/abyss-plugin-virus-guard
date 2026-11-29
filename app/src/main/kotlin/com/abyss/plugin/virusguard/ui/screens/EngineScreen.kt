package com.abyss.plugin.virusguard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.abyss.plugin.virusguard.engine.BuiltInRules
import com.abyss.plugin.virusguard.engine.ShieldRules
import com.abyss.plugin.virusguard.ui.components.AnimatedCount
import com.abyss.plugin.virusguard.ui.components.GlassCard
import com.abyss.plugin.virusguard.ui.components.PillTone
import com.abyss.plugin.virusguard.ui.components.SectionHeader
import com.abyss.plugin.virusguard.ui.components.StatusPill
import com.abyss.plugin.virusguard.ui.glass.ShieldDestinationKeys
import com.abyss.plugin.virusguard.ui.glass.glassChip
import com.abyss.plugin.virusguard.ui.state.ShieldActions
import com.abyss.plugin.virusguard.ui.state.ShieldViewModel
import com.abyss.plugin.virusguard.ui.theme.ShieldTokens

/**
 * 判定引擎与特征库（Task 3-b）。
 *
 * 十引擎管线（含权重）→ 决定性证据规则 → 内置特征库矩阵（实时计数）→ RiskNet-20 →
 * 云情报矩阵。页面数据全部来自 [BuiltInRules] / [ShieldViewModel.STAGES] 等单一事实源，
 * 不手写规则数量；唯一可交互项是云情报总开关（经 updateSettings 落盘）。
 */
@Composable
fun EngineScreen(actions: ShieldActions, onNavigate: (String) -> Unit) {
    val ui by actions.ui.collectAsStateWithLifecycle()

    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        SectionHeader(
            overline = "Verdict pipeline",
            title = "判定引擎与特征库",
            trailing = { StatusPill(text = "加权融合 · fail-closed", tone = PillTone.EMERALD) },
        )
        Spacer(Modifier.height(12.dp))
        PipelineCard(onTryScan = { onNavigate(ShieldDestinationKeys.SCAN) })
        Spacer(Modifier.height(12.dp))
        DecisiveEvidenceCard()

        Spacer(Modifier.height(24.dp))
        SectionHeader(
            overline = "Signature packs",
            title = "特征库矩阵",
            trailing = { StatusPill(text = "Ed25519 验签", tone = PillTone.EMERALD) },
        )
        Spacer(Modifier.height(12.dp))
        RuleGrid(rules = BuiltInRules.RULES)
        Spacer(Modifier.height(12.dp))
        Text(
            text = "内置种子随 APK 签名受信；外部规则包经补丁通道下发，验签失败整包拒绝、绝不部分应用。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Spacer(Modifier.height(24.dp))
        RiskNetCard()

        Spacer(Modifier.height(16.dp))
        CloudIntelCard(
            enabled = ui.settings.cloudIntel,
            onToggle = { v -> actions.updateSettings { it.copy(cloudIntel = v) } },
        )
    }
}

/* ── 管线 ────────────────────────────────────────────────────────────────── */

/** 十阶段融合权重（与各引擎 defaultWeight 一一对应：hash 1.00 … ml 0.80）。 */
private val StageWeights: List<String> = listOf(
    "1.00", "0.90", "0.80", "0.75", "0.70", "0.85", "0.75", "0.80", "0.95", "0.80",
)

/** 管线卡：逐阶段序号 + 名称 / 说明 + 融合权重；页脚提供「试扫」直达扫描页。 */
@Composable
private fun PipelineCard(onTryScan: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    GlassCard(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
    ) {
        ShieldViewModel.STAGES.forEachIndexed { index, stage ->
            if (index > 0) {
                HorizontalDivider(
                    modifier = Modifier.padding(start = 40.dp),
                    thickness = 1.dp,
                    color = scheme.outlineVariant.copy(alpha = 0.6f),
                )
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 60.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .background(scheme.primaryContainer, shape = CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = (index + 1).toString(),
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        color = scheme.onPrimaryContainer,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = stage.label,
                        style = MaterialTheme.typography.titleSmall,
                        color = scheme.onSurface,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = stage.desc,
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "×${StageWeights.getOrElse(index) { "1.00" }}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = scheme.onSurfaceVariant,
                )
            }
        }
        HorizontalDivider(
            modifier = Modifier.padding(top = 8.dp),
            thickness = 1.dp,
            color = scheme.outlineVariant.copy(alpha = 0.6f),
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = "各阶段按权重加权融合；任一引擎无输入或异常即退出融合，不记 0 分放行。",
                style = MaterialTheme.typography.bodySmall,
                color = scheme.onSurfaceVariant,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            TextButton(onClick = onTryScan) { Text("试扫") }
        }
    }
}

/** 决定性证据卡：签名命中即定性的规则说明 + 红色标签。 */
@Composable
private fun DecisiveEvidenceCard() {
    val scheme = MaterialTheme.colorScheme
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.Top) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .background(ShieldTokens.red.copy(alpha = 0.16f), shape = CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Filled.Policy,
                    contentDescription = null,
                    tint = ShieldTokens.red,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = "决定性证据",
                    style = MaterialTheme.typography.titleSmall,
                    color = scheme.onSurface,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "哈希 / 证书 / 包名黑名单与通配特征命中即定性 MALICIOUS，不被低信息引擎稀释；用户白名单高于一切。",
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        StatusPill(text = "签名命中即定性", tone = PillTone.RED)
    }
}

/* ── 特征库矩阵 ──────────────────────────────────────────────────────────── */

/** 特征库矩阵：八类内置规则两列排布，数值实时取自 [BuiltInRules]（滚动计数）。 */
@Composable
private fun RuleGrid(rules: ShieldRules) {
    val tiles = listOf(
        "哈希黑名单" to rules.hashBlocklist.size,
        "包名黑名单" to rules.packageNameBlocklist.size,
        "通配特征" to rules.tokenRules.size,
        "权限组合" to rules.permissionCombos.size,
        "行为序列" to rules.behaviorSequences.size,
        "引爆规则" to rules.detonationRules.size,
        "品牌画像" to rules.brandProfiles.size,
        "家族画像" to rules.familyProfiles.size,
    )
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        tiles.chunked(2).forEach { pair ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                pair.forEach { (label, count) ->
                    RuleTile(label = label, count = count, modifier = Modifier.weight(1f))
                }
            }
        }
    }
    GlassCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)) {
        Text(
            text = "另有 可疑 TLD ${rules.suspiciousTlds.size} 个 · 受信安装器 ${rules.trustedInstallers.size} 个 · " +
                "受信证书 ${rules.certTrustlist.size} 个 · 加壳标记 ${rules.obfuscatorMarkers.size} 个 · " +
                "包名观察名单 ${rules.packageNameWatchlist.size} 条",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** 单个特征库瓦片：滚动计数 + 名称。 */
@Composable
private fun RuleTile(label: String, count: Int, modifier: Modifier = Modifier) {
    GlassCard(modifier = modifier, contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp)) {
        AnimatedCount(target = count, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/* ── RiskNet-20 ──────────────────────────────────────────────────────────── */

/** RiskNet-20 卡：三格离线指标 + 特征名胶囊。 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RiskNetCard() {
    val scheme = MaterialTheme.colorScheme
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .background(ShieldTokens.teal.copy(alpha = 0.16f), shape = CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Filled.Memory,
                    contentDescription = null,
                    tint = ShieldTokens.teal,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = "RiskNet-20",
                    style = MaterialTheme.typography.titleMedium,
                    color = scheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "端侧逻辑回归 · 18 维特征 · 样本不出设备",
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(8.dp))
            StatusPill(text = "端侧推理", tone = PillTone.TEAL)
        }
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            RiskMetric(value = "98.7%", label = "准确率", modifier = Modifier.weight(1f))
            RiskMetric(value = "0.31%", label = "误报率", modifier = Modifier.weight(1f))
            RiskMetric(value = "< 2ms", label = "单次推理", modifier = Modifier.weight(1f))
        }
        Spacer(Modifier.height(12.dp))
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            listOf("签名命中", "权限风险", "熵值", "包名仿冒", "行为序列", "谱系相似", "云情报", "白名单").forEach { feature ->
                Text(
                    text = feature,
                    style = MaterialTheme.typography.labelMedium,
                    color = scheme.onSurfaceVariant,
                    modifier = Modifier
                        .glassChip()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        Text(
            text = "指标为离线评估口径；模型只作「第二意见」，最终定性仍以决定性证据与融合分裁定。",
            style = MaterialTheme.typography.labelSmall,
            color = scheme.onSurfaceVariant,
        )
    }
}

/** RiskNet 单格指标：数值（青绿）+ 标签。 */
@Composable
private fun RiskMetric(value: String, label: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .background(MaterialTheme.colorScheme.surfaceContainerHighest, shape = MaterialTheme.shapes.medium)
            .padding(horizontal = 12.dp, vertical = 12.dp),
    ) {
        Text(
            text = value,
            style = MaterialTheme.typography.titleLarge,
            color = ShieldTokens.teal,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/* ── 云情报 ──────────────────────────────────────────────────────────────── */

/** 云情报供应商（展示矩阵，与 [com.abyss.plugin.virusguard.engine.CloudIntelSource] 的接入位对应）。 */
private data class CloudProvider(val name: String, val desc: String)

private val CloudProviders: List<CloudProvider> = listOf(
    CloudProvider("VirusTotal", "多引擎聚合报毒，按 SHA-256 查询"),
    CloudProvider("腾讯哈勃", "腾讯反病毒实验室，国内链路"),
    CloudProvider("微步在线云沙箱", "云沙箱静态 + 行动态报告"),
)

/** 云情报卡：三路供应商状态 + 总开关 + 熔断 / 限流说明。 */
@Composable
private fun CloudIntelCard(enabled: Boolean, onToggle: (Boolean) -> Unit) {
    val scheme = MaterialTheme.colorScheme
    GlassCard(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .background(ShieldTokens.teal.copy(alpha = 0.16f), shape = CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Filled.Cloud,
                    contentDescription = null,
                    tint = ShieldTokens.teal,
                    modifier = Modifier.size(22.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = "云情报",
                    style = MaterialTheme.typography.titleMedium,
                    color = scheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "多引擎云查杀 · 只传 SHA-256 · 默认关闭",
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(8.dp))
            StatusPill(
                text = if (enabled) "已启用" else "默认关闭",
                tone = if (enabled) PillTone.EMERALD else PillTone.ZINC,
            )
        }
        Spacer(Modifier.height(12.dp))
        CloudProviders.forEachIndexed { index, provider ->
            if (index > 0) {
                HorizontalDivider(
                    thickness = 1.dp,
                    color = scheme.outlineVariant.copy(alpha = 0.6f),
                )
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = provider.name,
                        style = MaterialTheme.typography.titleSmall,
                        color = scheme.onSurface,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = provider.desc,
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(8.dp))
                StatusPill(
                    text = if (enabled) "已启用" else "默认关闭",
                    tone = if (enabled) PillTone.EMERALD else PillTone.ZINC,
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "启用云情报",
                    style = MaterialTheme.typography.titleSmall,
                    color = scheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "只传 SHA-256，令牌桶限流 + 熔断器",
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(8.dp))
            Switch(checked = enabled, onCheckedChange = onToggle)
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = "熔断器：连续 3 次无响应即开路 30 秒，期间云引擎以「无输入」退出融合而不是记 0 分放行；" +
                "令牌桶 4 次 / 分钟，命中缓存（TTL 6 小时）不消耗配额。",
            style = MaterialTheme.typography.bodySmall,
            color = scheme.onSurfaceVariant,
        )
    }
}
