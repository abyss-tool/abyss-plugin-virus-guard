package com.abyss.plugin.virusguard.engine

import java.util.UUID

/**
 * Gen-20 判定管线
 * ================
 * 四层十引擎 + ML 第二意见 → 置信度加权融合 → fail-closed 裁决：
 *
 *   L1 精确层   哈希比对（SHA-256 + 布隆预过滤）
 *   L2 静态层   签名与特征 · 启发式分析 · 熵值载荷 · 模糊哈希谱系
 *   L3 动态层   行为画像 · 模拟引爆（静态特征 → 动态轨迹推断）
 *   L4 情报层   网络信誉（URL 词法）· 云情报（默认离线）· RiskNet-20 ML 集成
 *
 * 工程纪律：
 *  - 纯 JVM：无 Android 依赖，CI 的 JVM 单测覆盖全部引擎与融合路径；
 *  - 确定性：同一输入 + 同一规则集 = 同一裁决（噪声由目标哈希种子驱动）；
 *  - fail-closed：引擎无输入 / 异常 / 短目标 → 不参与放行；信号不足 → UNKNOWN；
 *  - 可审计：每个引擎的分数、权重、置信度、理由、引爆轨迹全部进报告。
 */
class Gen20Pipeline(
    cloud: CloudIntelEngine = CloudIntelEngine.offline(),
) {
    private val detonation = DetonationEngine()
    private val stage1: List<Engine> = listOf(
        HashEngine(),
        // 内容特征（打重打包 / 重签名克隆体）：整包哈希与证书指纹恰恰是重打包
        // 最容易改掉的两样，内容条目本身才是稳定锚 —— 与哈希层同属精确/静态层。
        ContentFeatureEngine(),
        SignatureEngine(),
        HeuristicEngine(),
        EntropyEngine(),
        FuzzyHashEngine(),
        BehaviorEngine(),
        NetworkRepEngine(),
        detonation,
        cloud,
    )
    private val ml = MlEngine()
    private val fusion = FusionEngine()

    /** 管线引擎总数（判定引擎 + 一个 ML 集成）。 */
    val engineCount: Int get() = stage1.size + 1

    /**
     * @param whitelist 白名单快照（N-WL-001）：非 null 时签名证书主键命中即
     *   **硬短路**（在融合器之前返回 EXEMPT 语义的 CLEAN，不进入任何引擎）；
     *   null = M1 兼容路径，布尔入参 [ThreatInput.userWhitelisted] 语义不变
     *   （不再作为可信事实源，仅由采集层过渡使用）。
     */
    fun analyze(
        input: ThreatInput,
        rules: ShieldRules = ShieldRules.builtin(),
        now: Long = System.currentTimeMillis(),
        whitelist: WhitelistSnapshot? = null,
    ): VerdictReport {
        val started = System.nanoTime()
        val sha = input.apkSha256?.trim()?.lowerNorm()?.takeIf { it.isNotEmpty() } ?: sha256Hex(input.target)
        whitelistShortCircuit(input, whitelist, sha, started, now)?.let { return it }
        val index = RuleIndex.of(rules)

        val scores = stage1.filter { it.applicable(input) }.map { engine ->
            runCatching { engine.evaluate(input, index) }.getOrElse { error ->
                // 引擎异常 = 退出融合（confidence 0），并留下审计痕迹 —— 引擎挂了不会变成放行
                EngineScore(
                    key = engine.key,
                    label = engine.label,
                    score = 0,
                    note = "引擎异常：${error::class.java.simpleName}: ${error.message.orEmpty().take(80)}（fail-closed：不参与放行）",
                    weight = engine.defaultWeight,
                    confidence = 0,
                )
            }
        }.toMutableList()

        val mlScore = runCatching { ml.evaluate(input, scores) }.getOrElse { error ->
            EngineScore(ml.key, ml.label, 50, "ML 推理异常：${error.message.orEmpty().take(80)}（按先验 0.5 计）", ml.weight, 30)
        }
        scores += mlScore

        val result = fusion.fuse(input, scores, sha)
        val traces = if (detonation.applicable(input)) detonation.inferTraces(input, rules) else emptyList()
        val lineage = scores
            .filter { it.key == "lineage" && it.family != null && (it.similarity ?: 0) >= 40 }
            .maxByOrNull { it.similarity ?: 0 }
            ?.let { LineageMatch(it.family.orEmpty(), it.similarity ?: 0) }

        return VerdictReport(
            id = UUID.randomUUID().toString(),
            target = input.target,
            kind = input.kind,
            verdict = result.verdict,
            confidence = result.confidence,
            fusedScore = result.fusedScore,
            family = result.family,
            lineage = lineage,
            sha256 = sha,
            engines = scores,
            signals = result.signals,
            traces = traces,
            whitelisted = input.userWhitelisted,
            durationMs = (System.nanoTime() - started) / 1_000_000,
            createdAt = now,
        )
    }

    /**
     * 白名单硬短路（N-WL-001）：签名证书主键命中 SCAN_EXEMPT 即在融合器之前返回。
     *
     * 短路语义：不受档位 / 置信度 / 云查 / 候选归因影响 —— 命中即 EXEMPT（CLEAN
     * + whitelisted=true），引擎一个都不跑（省电）也不给「看起来扫过了」的假象，
     * signals 首条就是「白名单短路」的审计原因与代际。
     */
    private fun whitelistShortCircuit(
        input: ThreatInput,
        whitelist: WhitelistSnapshot?,
        sha: String,
        startedNanos: Long,
        now: Long,
    ): VerdictReport? {
        if (whitelist == null) return null
        val inputCerts = input.signerCertSha256.mapNotNull { WhitelistLedger.normalizeCert(it) }.toSet()
        if (inputCerts.isEmpty()) return null
        val hit = whitelist.entries.firstOrNull { entry ->
            val cert = entry.signerCertSha256 ?: return@firstOrNull false
            entry.confirmed &&
                cert in inputCerts &&
                WhitelistScope.SCAN_EXEMPT in entry.scopes &&
                entry.packageName == input.effectivePackage
        } ?: return null
        return VerdictReport(
            id = UUID.randomUUID().toString(),
            target = input.target,
            kind = input.kind,
            verdict = ThreatVerdict.CLEAN,
            confidence = 97,
            fusedScore = 0,
            family = null,
            lineage = null,
            sha256 = sha,
            engines = emptyList(),
            signals = listOf(
                Signal(
                    source = "whitelist-ledger",
                    severity = Severity.CLEAN,
                    message = "病毒白名单硬短路：签名证书命中（包 ${hit.packageName}，代 ${whitelist.generation}）—— 高于档位与引擎的一切结论",
                    weight = 1.0,
                ),
            ),
            traces = emptyList(),
            whitelisted = true,
            durationMs = (System.nanoTime() - startedNanos) / 1_000_000,
            createdAt = now,
        )
    }
}

/**
 * 门面 —— 数据层 / 服务层 / UI 只认这一个入口：
 *  - [analyze]：输入 → 完整报告；
 *  - [decide]：报告 + 档位 → 处置动作。
 */
object ShieldAnalyzer {
    val pipeline: Gen20Pipeline = Gen20Pipeline()

    fun analyze(input: ThreatInput, rules: ShieldRules = ShieldRules.builtin()): VerdictReport =
        pipeline.analyze(input, rules)

    /** 白名单快照版（N-WL-001 硬短路路径；规则取内置集）。 */
    fun analyze(input: ThreatInput, whitelist: WhitelistSnapshot?): VerdictReport =
        pipeline.analyze(input, ShieldRules.builtin(), System.currentTimeMillis(), whitelist)

    fun decide(report: VerdictReport, level: ProtectionLevel): PolicyDecision =
        PolicyEngine.decide(report, level)
}
