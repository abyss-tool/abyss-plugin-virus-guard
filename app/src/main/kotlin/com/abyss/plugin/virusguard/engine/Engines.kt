package com.abyss.plugin.virusguard.engine

import com.abyss.plugin.virusguard.verdict.VerdictEngine

/**
 * 规则索引 —— 把 [ShieldRules] 预处理成判定期的数据结构：
 *  - 哈希黑名单 → 布隆过滤器；
 *  - 家族画像 → 预 token 化 + 预模糊哈希签名。
 *
 * 按规则集实例缓存（同一实例反复判定零重复构建）。
 */
class RuleIndex(val rules: ShieldRules) {

    val hashBloom: BloomFilter? = if (rules.hashBlocklist.isEmpty()) null else BloomFilter.of(rules.hashBlocklist)

    private class LineageTemplate(val family: String, val tokens: Set<String>, val signature: String)

    private val lineageTemplates: List<LineageTemplate> = rules.familyProfiles.map { p ->
        val tokens = p.templates.flatMap { FuzzyHash.tokens(it) }.toSet()
        LineageTemplate(p.family, tokens, FuzzyHash.of(tokens.sorted().joinToString(" ")))
    }

    /**
     * 谱系最佳匹配：相似度 = max(模糊哈希签名相似度, token 重合系数)。
     * 重合系数用 intersection / min(|A|,|B|)（而非 Jaccard）：短输入对长模板
     * 用 Jaccard 会被并集稀释；且要求交集 ≥ 4 个 token，避免两三个巧合词
     * 就被归因成家族。
     */
    fun bestLineage(featureTokens: Set<String>, featureSignature: String): LineageMatch? {
        var best: LineageMatch? = null
        for (t in lineageTemplates) {
            val inter = featureTokens.intersect(t.tokens).size
            val overlap = if (inter < 4 || featureTokens.isEmpty() || t.tokens.isEmpty()) {
                0
            } else {
                (inter.toDouble() / minOf(featureTokens.size, t.tokens.size) * 100).toInt()
            }
            val fuzzy = FuzzyHash.similarity(featureSignature, t.signature)
            val sim = maxOf(fuzzy, overlap)
            if (best == null || sim > best!!.similarity) best = LineageMatch(t.family, sim)
        }
        return best
    }

    companion object {
        @Volatile
        private var cached: RuleIndex? = null

        @Synchronized
        fun of(rules: ShieldRules): RuleIndex {
            val c = cached
            if (c != null && c.rules === rules) return c
            return RuleIndex(rules).also { cached = it }
        }
    }
}

/* ════════════════════════════════════════════════════════════════════════
   第一层 · 精确层
   ════════════════════════════════════════════════════════════════════════ */

/** 哈希比对：SHA-256 精确黑名单 + 布隆预过滤（无假阴性，假阳性由精确复核兜住）。 */
class HashEngine : Engine {
    override val key = "hash"
    override val label = "哈希比对"
    override val defaultWeight = 1.0

    override fun applicable(input: ThreatInput): Boolean = !input.apkSha256.isNullOrBlank()

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val hash = input.apkSha256.orEmpty().trim().lowerNorm()
        val bloom = index.hashBloom
        if (bloom == null) return score(2, "哈希黑名单未加载（特征库为空，仅作弱信号）", 20)
        val hit = bloom.mightContain(hash) && hash in index.rules.hashBlocklist
        return if (hit) {
            score(100, "命中 SHA-256 黑名单（布隆预过滤 + 精确复核）", 100, index.rules.hashFamilies[hash], decisive = true)
        } else {
            // 未命中是「弱证据」：新样本天然不在黑名单里，置信度刻意压低，
            // 避免它在与启发式 / 行为引擎的融合里稀释真实威胁信号
            score(2, "黑名单无命中（SHA-256 精确比对 + 布隆预过滤）", 45)
        }
    }
}

/* ════════════════════════════════════════════════════════════════════════
   第二层 · 静态层
   ════════════════════════════════════════════════════════════════════════ */

/**
 * 签名与特征：证书指纹信誉 / 包名黑名单与观察名单 / 通配特征 token / 安装来源。
 * APK 走完整链；FILE / URL 只走通配特征（token 规则）。
 */
class SignatureEngine : Engine {
    override val key = "signature"
    override val label = "签名与特征"
    override val defaultWeight = 0.9

    override fun applicable(input: ThreatInput): Boolean = true

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val rules = index.rules
        val notes = mutableListOf<String>()
        var risk = 0.0
        var family: String? = null
        var confidence = 75
        var decisive = false

        if (input.kind == TargetKind.APK) {
            val certs = input.signerCertSha256.map { it.trim().lowerNorm() }.filter { it.isNotEmpty() }
            when {
                certs.isEmpty() -> {
                    risk += 55
                    notes += "无有效签名（空签名 / 调试签名）"
                    confidence -= 10
                }
                certs.any { it in rules.certBlocklist } -> {
                    risk += 95
                    notes += "签名证书指纹命中黑名单"
                    decisive = true
                }
                certs.any { it in rules.certTrustlist } -> notes += "可信发布者证书"
                else -> {
                    risk += 10
                    notes += "证书信誉未知（既非黑名单亦非信任库）"
                }
            }
            val pkg = input.effectivePackage.lowerNorm()
            if (VerdictEngine.matchesBlocklist(pkg, rules.packageNameBlocklist)) {
                risk += 90
                notes += "包名命中黑名单"
                decisive = true
            } else if (VerdictEngine.matchesBlocklist(pkg, rules.packageNameWatchlist)) {
                risk += 40
                notes += "包名命中观察名单"
            }
            val installer = input.installerPackage?.trim()?.lowerNorm()
            when {
                installer == null -> {
                    risk += 5
                    notes += "安装来源未知"
                }
                installer in rules.trustedInstallers -> notes += "安装来源可信（$installer）"
                else -> {
                    risk += 15
                    notes += "非可信安装来源（$installer）"
                }
            }
        }

        val tokenHit = rules.tokenRules.firstOrNull { it.pattern.containsMatchIn(input.target) }
        if (tokenHit != null) {
            risk += 80
            notes += "通配特征命中 → ${tokenHit.family}"
            family = tokenHit.family
            decisive = true
        }
        if (risk == 0.0) {
            risk = 6.0
            notes += "特征与信誉平稳"
        }
        return score(clampScore(risk), notes.joinToString("；"), confidence, family, decisive = decisive)
    }
}

/**
 * 启发式分析：危险权限组合 / 品牌仿冒（标签匹配 + Damerau-Levenshtein）/ 结构异常
 * （多 DEX 拼接 / 原生库异常 / 资产伪装 / 加固混淆标记 / 内嵌 URL 密集）。
 */
class HeuristicEngine : Engine {
    override val key = "heuristic"
    override val label = "启发式分析"
    override val defaultWeight = 0.8

    override fun applicable(input: ThreatInput): Boolean = input.kind != TargetKind.URL

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val rules = index.rules
        val notes = mutableListOf<String>()
        var risk = 5.0
        var confidence = 80

        val perms = input.requestedPermissions.map { it.trim().lowerNorm() }.filter { it.isNotEmpty() }.toSet()
        val combos = rules.permissionCombos.filter { c ->
            c.allOf.all { it.lowerNorm() in perms } && (c.anyOf.isEmpty() || c.anyOf.any { it.lowerNorm() in perms })
        }
        if (combos.isNotEmpty()) {
            risk += combos.sumOf { it.points }
            notes += "权限组合：" + combos.joinToString(" / ") { it.label }
        } else if (input.kind == TargetKind.APK) {
            if (perms.isEmpty()) {
                notes += "无权限清单（信息不足）"
                confidence -= 20
            } else {
                notes += "权限组合平稳"
            }
        }

        val pkg = input.effectivePackage.lowerNorm()
        if (pkg.isNotEmpty() && !pkg.startsWith("com.android.") && !pkg.startsWith("com.google.")) {
            val labels = pkg.split('.').filter { it.isNotEmpty() }
            val core = labels.filter { it !in GENERIC_LABELS }.takeLast(2).joinToString(".")
            val brand = rules.brandProfiles.firstOrNull { b ->
                pkg !in b.ownedPackages && b.tokens.any { t ->
                    val tok = t.lowerNorm()
                    labels.any { it == tok || (tok.length >= 5 && (it.startsWith(tok) || it.endsWith(tok))) } ||
                        (core != tok && core.isNotEmpty() && EditDistance.similarity(core, tok) >= 72)
                }
            }
            if (brand != null) {
                risk += 60
                notes += "仿冒品牌「${brand.name}」（包名含品牌特征但非官方包）"
            }
        }

        input.dexCount?.let {
            if (it >= 6) {
                risk += 20
                notes += "多 DEX 拼接（$it 个）"
            } else if (it >= 4) {
                risk += 12
                notes += "DEX 数量偏多（$it 个）"
            }
        }
        input.nativeLibCount?.let {
            if (it >= 8) {
                risk += 10
                notes += "原生库数量异常（$it 个）"
            }
        }
        if (input.assetDisguiseHits > 0) {
            risk += (input.assetDisguiseHits * 15).coerceAtMost(45)
            notes += "资产目录伪装（${input.assetDisguiseHits} 处）"
        }
        if (input.obfuscatorHits > 0) {
            risk += (input.obfuscatorHits * 15).coerceAtMost(45)
            notes += "加固 / 混淆标记（${input.obfuscatorHits} 处）"
        }
        if (input.embeddedUrlCount >= 10) {
            risk += 8
            notes += "内嵌 URL 密集（${input.embeddedUrlCount} 条）"
        }
        if (notes.isEmpty()) notes += "静态特征平稳"
        return score(clampScore(risk), notes.joinToString("；"), confidence)
    }

    private companion object {
        val GENERIC_LABELS = setOf("com", "org", "net", "io", "app", "android", "mobile", "info")
    }
}

/** 熵值载荷分析：高熵加密 / 加壳载荷是绕过特征库的标准手法。 */
class EntropyEngine : Engine {
    override val key = "entropy"
    override val label = "熵值载荷"
    override val defaultWeight = 0.75

    override fun applicable(input: ThreatInput): Boolean = input.maxPayloadEntropy != null

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val e = input.maxPayloadEntropy ?: return score(0, "无熵值输入", 0)
        val largeHighEntropy = e >= 7.0 && (input.fileSizeBytes ?: 0L) > 30_000_000L
        val base = when {
            e >= 7.5 -> 85.0 to "高熵加密载荷（疑似加壳 / 绕过特征）"
            e >= 7.0 -> 60.0 to "熵值偏高（压缩 / 加密段）"
            e >= 6.5 -> 35.0 to "熵值轻微偏高"
            else -> 6.0 to "熵值平稳"
        }
        val risk = base.first + if (largeHighEntropy) 8.0 else 0.0
        val note = base.second + if (largeHighEntropy) "；大体积高熵载荷" else ""
        return score(clampScore(risk), note, 85)
    }
}

/** 模糊哈希谱系：对抗多态变形 —— 改几个字符躲得过精确哈希，躲不过谱系。 */
class FuzzyHashEngine : Engine {
    override val key = "lineage"
    override val label = "模糊哈希谱系"
    override val defaultWeight = 0.7

    override fun applicable(input: ThreatInput): Boolean = true

    fun featureString(input: ThreatInput): String = buildString {
        append(input.kind.name.lowerNorm()).append(' ')
        append(input.effectivePackage.ifEmpty { input.target }.lowerNorm()).append(' ')
        append("signer ").append(input.signerCertSha256.firstOrNull()?.take(8)?.lowerNorm() ?: "none").append(' ')
        input.requestedPermissions.forEach {
            append(it.lowerNorm().removePrefix("android.permission.").replace('_', ' ')).append(' ')
        }
        input.behaviorFlags.forEach { append(it.name.lowerNorm().replace('_', ' ')).append(' ') }
        if (input.maxPayloadEntropy != null) {
            append("entropy ").append(if (input.maxPayloadEntropy >= 7.0) "high" else "normal")
        }
    }

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val tokens = FuzzyHash.tokens(featureString(input))
        val signature = FuzzyHash.of(tokens.sorted().joinToString(" "))
        val best = index.bestLineage(tokens, signature)
            ?: return score(5, "家族画像为空（谱系归因未启用）", 30)
        return when {
            best.similarity >= 65 -> score(
                best.similarity,
                "谱系归因 → ${best.family}（模糊哈希 + token 重合度 ${best.similarity}%）",
                85,
                best.family,
                best.similarity,
            )
            best.similarity >= 40 -> score(
                40,
                "疑似 ${best.family} 变种谱系（相似度 ${best.similarity}%）",
                60,
                best.family,
                best.similarity,
            )
            else -> score(6, "无已知家族谱系匹配（最高 ${best.family} ${best.similarity}%）", 70)
        }
    }
}

/* ════════════════════════════════════════════════════════════════════════
   第三层 · 动态层
   ════════════════════════════════════════════════════════════════════════ */

/** 行为画像：行为原语集合对已知滥用序列做「⊇ 命中」，而不是单点阈值。 */
class BehaviorEngine : Engine {
    override val key = "behavior"
    override val label = "行为画像"
    override val defaultWeight = 0.85

    override fun applicable(input: ThreatInput): Boolean = input.kind == TargetKind.APK

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val flags = input.behaviorFlags
        val hits = index.rules.behaviorSequences.filter { flags.containsAll(it.flags) }
        if (hits.isNotEmpty()) {
            val family = hits.maxByOrNull { it.points }?.family
            return score(
                clampScore(hits.sumOf { it.points }.toDouble()),
                "行为序列：" + hits.joinToString(" / ") { "${it.name}（${it.points}）" },
                90,
                family,
            )
        }
        return if (flags.isEmpty()) {
            score(5, "无行为观测数据（静态模式：由权限组合推断）", 40)
        } else {
            score(12, "存在观测行为但未命中滥用序列：${flags.joinToString { it.name.lowerNorm() }}", 70)
        }
    }
}

/**
 * 模拟引爆：静态特征 → 动态轨迹推断（**不是真实沙箱**，如实标注）。
 * 规则形如「行为原语 ⊆ 输入 且 权限 ⊆ 输入 → 轨迹 + 分值」。
 */
class DetonationEngine : Engine {
    override val key = "detonation"
    override val label = "模拟引爆"
    override val defaultWeight = 0.75

    override fun applicable(input: ThreatInput): Boolean = input.kind == TargetKind.APK

    fun inferTraces(input: ThreatInput, rules: ShieldRules): List<Trace> {
        val perms = input.requestedPermissions.map { it.trim().lowerNorm() }.toSet()
        val flags = input.behaviorFlags
        return rules.detonationRules.filter { r ->
            val hasCondition = r.requires.isNotEmpty() || r.requiresAllPermissions.isNotEmpty() || r.requiresAnyPermission.isNotEmpty()
            hasCondition && flags.containsAll(r.requires) &&
                r.requiresAllPermissions.all { it.lowerNorm() in perms } &&
                (r.requiresAnyPermission.isEmpty() || r.requiresAnyPermission.any { it.lowerNorm() in perms })
        }.map { Trace("detonation:${it.name}", it.trace, it.points, it.family) }
    }

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val traces = inferTraces(input, index.rules)
        if (traces.isEmpty()) {
            return score(5, "模拟引爆完成：未见异常轨迹（静态推断，非真实沙箱）", 75)
        }
        val family = traces.maxByOrNull { it.risk }?.family
        return score(
            clampScore(10.0 + traces.sumOf { it.risk }),
            traces.joinToString("；") { it.message },
            85,
            family,
        )
    }
}

/* ════════════════════════════════════════════════════════════════════════
   第四层 · 情报层（URL 词法信誉；云情报与 ML 见独立文件）
   ════════════════════════════════════════════════════════════════════════ */

/** 网络信誉：URL 词法特征（离线、不发请求）；解析失败按 fail-closed 记可疑。 */
class NetworkRepEngine : Engine {
    override val key = "network"
    override val label = "网络信誉"
    override val defaultWeight = 0.8

    override fun applicable(input: ThreatInput): Boolean = input.kind == TargetKind.URL

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val rules = index.rules
        val f = input.urlFeatures
            ?: UrlFeatures.parse(input.target, rules.brandProfiles, rules.suspiciousTlds)
            ?: return score(50, "URL 无法解析（fail-closed：不视为安全）", 40)
        val factors = mutableListOf<Pair<Int, String>>()
        if (f.hasIpLiteralHost) factors += 20 to "IP 字面量主机"
        if (f.hasPunycode) factors += 20 to "punycode 域名"
        if (f.hasAtSign) factors += 35 to "userinfo 戏法（good.com@evil.xyz）"
        if (f.subdomainDepth >= 5) factors += 25 to "子域深度 ${f.subdomainDepth}" else if (f.subdomainDepth >= 3) factors += 15 to "子域深度 ${f.subdomainDepth}"
        if (f.digitsInHost >= 4) factors += 15 to "主机数字密集（${f.digitsInHost}）"
        if (f.hyphensInHost >= 3) factors += 10 to "连字符密集（${f.hyphensInHost}）"
        if (f.hasSuspiciousTld) factors += 25 to "可疑 TLD"
        if (f.keywordInSubdomain) factors += 25 to "子域含钓鱼关键词"
        if (f.brandMismatch) factors += 60 to "品牌错配（品牌 token 出现在非品牌域名）"
        if (f.host.length > 35) factors += 10 to "主机名过长（${f.host.length}）"
        input.domainAgeDays?.let {
            if (it < 30) factors += 20 to "域名注册不足 30 天" else if (it < 90) factors += 10 to "域名注册不足 90 天"
        }
        val risk = if (factors.isEmpty()) 3.0 else factors.sumOf { it.first }.toDouble()
        val note = if (factors.isEmpty()) "词法特征平稳（${f.host}）" else factors.joinToString("；") { "${it.second}（+${it.first}）" }
        return score(clampScore(risk), note, 85)
    }
}
