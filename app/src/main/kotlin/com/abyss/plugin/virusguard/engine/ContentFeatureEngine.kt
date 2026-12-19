package com.abyss.plugin.virusguard.engine

/**
 * 内容特征引擎（ContentFeatureEngine）—— 打「改包名 / 改名 / 重签名」的克隆体。
 *
 * 问题：整包哈希与签名证书是重打包者最容易改掉的两样东西。一个样本只要
 * 改包名 + 换应用名 + 用新密钥重签名，哈希黑名单与证书黑名单同时失效，
 * 包名规则也失效 —— 现有信号链对这类克隆体是瞎的。
 *
 * 解法：锚到 APK **内部条目**（[ContentProfile]）。
 *  1. 内容摘要精确命中（[ContentSeed.contentDigest]）→ 决定性证据；
 *  2. 条目集合相似度（共享 DEX / 资产条目数 ÷ 种子规模）≥ [ContentSeed.minSimilarity]
 *     → 决定性证据，并归因到家族。克隆体必然与母体共享绝大多数 DEX 与资产，
 *     无关应用之间不会有这种重合 —— 所以这一条可以定性，不需要其他引擎背书；
 *  3. 「重打包正版」识别（[ContentSeed.legitSignerCertSha256] 非空的种子）：
 *     内容与正版高度一致，但签名证书不是正版发布者 → 判定为重打包克隆。
 *     这是纯签名/哈希链路做不到的判定：它比的是「内容像不像正版」，
 *     而不是「签名是不是正版」。
 *
 * 纪律：
 *  - 无内容指纹 = 无输入（confidence 0，退出融合），**不是**「干净」；
 *  - 相似度低于阈值只给弱信号（低分 + 低置信），绝不上调为可疑 ——
 *    公共库、开源 UI 框架会让两个无关应用共享少量条目，巧合不能定性；
 *  - 决定性证据只由「精确摘要命中」或「相似度达阈值」给出，两者都可复算。
 */
class ContentFeatureEngine : Engine {
    override val key = "content"
    override val label = "内容特征"
    override val defaultWeight = 0.95

    override fun applicable(input: ThreatInput): Boolean = input.contentProfile?.hasContent == true

    override fun evaluate(input: ThreatInput, index: RuleIndex): EngineScore {
        val profile = input.contentProfile ?: return score(0, "无内容指纹输入", 0)
        if (!profile.hasContent) return score(0, "内容指纹为空（无条目）", 0)
        val rules = index.rules
        if (rules.contentSeeds.isEmpty()) {
            return score(4, "内容特征库未加载（仅作弱信号）", 25)
        }

        // ① 内容摘要精确命中（规则包里放的是稳定摘要，不是整包哈希）
        val digest = profile.contentDigest
        rules.contentSeeds.firstOrNull { it.contentDigest == digest }?.let { seed ->
            return score(
                100,
                "内容摘要精确命中 → ${seed.family}（整包内容一致，改包名 / 改名 / 重签名均不改变内容）",
                100,
                seed.family,
                decisive = true,
            )
        }

        // ② 条目集合相似度 + ③ 重打包正版识别
        var best: ContentMatch? = null
        for (seed in rules.contentSeeds) {
            val shared = profile.contentEntryHashes.intersect(seed.contentEntryHashes).size
            val seedSize = seed.contentEntryHashes.size
            if (seedSize == 0 || shared < seed.minSharedEntries) continue
            val similarity = (shared * 100.0 / seedSize).toInt().coerceIn(0, 100)
            if (similarity < seed.minSimilarity) continue
            val structureOverlap = structureOverlap(profile, seed)
            val score = (70 + similarity * 0.3).toInt().coerceIn(0, 100)
            if (best == null || similarity > best!!.similarity) {
                best = ContentMatch(seed, shared, similarity, structureOverlap, score)
            }
        }
        if (best != null) {
            val seed = best!!.seed
            val detail = buildString {
                append("内容相似 ${best!!.similarity}%（共享条目 ${best!!.shared}/${seed.contentEntryHashes.size}）")
                if (best!!.structureOverlap > 0) append("，组件结构重合 ${best!!.structureOverlap}%")
                append(" → ")
                append(seed.family)
            }
            // ③ 重打包正版：内容像正版、签名不是正版 → 决定性重打包克隆
            val legitSigner = seed.legitSignerCertSha256
            if (legitSigner != null) {
                val signerHit = input.signerCertSha256.any { WhitelistLedger.normalizeCert(it) == WhitelistLedger.normalizeCert(legitSigner) }
                if (!signerHit) {
                    return score(
                        100,
                        "$detail —— 内容与正版一致但签名非官方发布者（重打包克隆）",
                        95,
                        seed.family,
                        best!!.similarity,
                        decisive = true,
                    )
                }
                return score(
                    best!!.score,
                    "$detail —— 签名为正版发布者（内容一致属正常升级）",
                    80,
                    seed.family,
                    best!!.similarity,
                )
            }
            return score(
                best!!.score,
                "$detail（内容条目集合重合达定性线）",
                88,
                seed.family,
                best!!.similarity,
                decisive = true,
            )
        }

        // ④ 弱信号：有重合但不足定性（公共库 / 开源框架的巧合）
        val weakShared = rules.contentSeeds.maxOfOrNull { seed ->
            if (seed.contentEntryHashes.isEmpty()) 0
            else profile.contentEntryHashes.intersect(seed.contentEntryHashes).size
        } ?: 0
        return if (weakShared > 0) {
            score(
                8,
                "内容条目有少量重合（$weakShared 个，未达定性线）—— 可能是公共库巧合，不单独定性",
                55,
            )
        } else {
            score(4, "内容指纹未命中已知家族", 85)
        }
    }

    /** 组件结构重合度（%）：改包名改不干净的克隆体在此露馅。 */
    private fun structureOverlap(profile: ContentProfile, seed: ContentSeed): Int {
        if (seed.componentClasses.isEmpty() || profile.componentClasses.isEmpty()) return 0
        val shared = profile.componentClasses.intersect(seed.componentClasses).size
        return (shared * 100.0 / seed.componentClasses.size).toInt().coerceIn(0, 100)
    }

    private data class ContentMatch(
        val seed: ContentSeed,
        val shared: Int,
        val similarity: Int,
        val structureOverlap: Int,
        val score: Int,
    )
}
