package com.abyss.plugin.virusguard.engine

/**
 * 模糊哈希（ssdeep 血统的滚动哈希签名）—— 多态谱系归因的核心。
 *
 * 病毒作者改一个字符就能躲过精确哈希；模糊哈希对「内容大体相同、局部改动」
 * 的样本保持稳定 —— 这是对抗多态变形（polymorphism）的标准工程手段。
 *
 * 签名格式 `blockSize:粗粒度签名:细粒度签名`。
 *
 * 局部性是关键设计（spamsum / CTPH 同款）： emission 触发点由**滑动窗口**滚动哈希
 * 决定，输出的字符也是这个窗口哈希 —— 两者都只看局部 7 字节，所以一处改动最多
 * 改变附近的 1~2 个签名字符，而不是级联到末尾。
 * 相似度 = 细粒度签名的编辑距离归一；块大小相差超过 1.5 倍视为不可比。
 *
 * 对「特征串」（包名 + 权限 + 行为原语拼接）额外提供 [lineageSimilarity]：
 * token 化后取「模糊哈希签名相似度」与「token 重合度」的较大者 ——
 * 前者抓结构相似，后者抓能力面重合，两者互补。
 */
object FuzzyHash {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val WINDOW = 7
    private const val ROLL_BASE = 256L
    private const val ROLL_MOD = 2147483647L // 2^31 - 1（Rabin-Karp 同款梅森素数）
    // 加入新字节后窗口覆盖 W+1 字节（最旧字节幂次为 W），移除它须减 b[i-W] * BASE^W
    private val ROLL_POW: Long = run {
        var p = 1L
        repeat(WINDOW) { p = (p * ROLL_BASE) % ROLL_MOD }
        p
    }
    private val TOKEN_SPLIT = Regex("[^A-Za-z0-9]+")
    private val GENERIC_TOKENS = setOf(
        "apk", "url", "file", "signer", "none", "perms", "beh", "entropy", "normal", "high",
        "android", "permission", "com", "app", "pro", "free",
    )

    fun of(input: String): String = of(input.toByteArray(Charsets.UTF_8))

    fun of(bytes: ByteArray): String {
        if (bytes.isEmpty()) return "0::"
        var blockSize = 3
        while (blockSize * 64 < bytes.size && blockSize < 4096) blockSize = blockSize shl 1
        val fine = signature(bytes, emitEvery = 10)
        val coarse = signature(bytes, emitEvery = 64)
        return "$blockSize:$coarse:$fine"
    }

    /**
     * 滚动哈希签名（spamsum / CTHP 血统）：滑动窗口 Rabin-Karp 哈希每 [emitEvery]
     * 次平均触发一次 emission，**输出的字符就是窗口哈希本身**（alphabet[rh % 64]），
     * 收尾字符用块内累加哈希。触发点与字符都只依赖局部 7 字节窗口 ——
     * 插入 / 删除 / 替换一个字符只改变插入点附近的 1~2 个窗口，签名的其余部分
     * 原样保留（块累加哈希出字符做不到这点：边界一漂移，每块都变）。
     */
    private fun signature(bytes: ByteArray, emitEvery: Int): String {
        val sb = StringBuilder()
        var rh = 0L
        var block = 0L
        for (i in bytes.indices) {
            val c = bytes[i].toLong() and 0xFF
            rh = (rh * ROLL_BASE + c) % ROLL_MOD
            if (i >= WINDOW) {
                val removed = bytes[i - WINDOW].toLong() and 0xFF
                rh = ((rh - removed * ROLL_POW) % ROLL_MOD + ROLL_MOD) % ROLL_MOD
            }
            block = (block * 31 + c + 1) % 1_000_003L
            if (i >= WINDOW && rh % emitEvery == 0L) {
                sb.append(ALPHABET[(rh % ALPHABET.length).toInt()])
                block = 0
            }
        }
        sb.append(ALPHABET[(block % ALPHABET.length).toInt()])
        return sb.toString()
    }

    /** 两个签名的相似度 0..100；签名过短或块大小差异过大返回 0。 */
    fun similarity(sigA: String, sigB: String): Int {
        val a = parts(sigA) ?: return 0
        val b = parts(sigB) ?: return 0
        if (a.first == 0 || b.first == 0) return 0
        val ratio = maxOf(a.first, b.first).toDouble() / minOf(a.first, b.first)
        if (ratio > 1.5) return 0
        val s1 = a.third
        val s2 = b.third
        if (s1.length < 2 || s2.length < 2) return 0
        val d = EditDistance.distance(s1, s2)
        return ((1.0 - d.toDouble() / maxOf(s1.length, s2.length)) * 100).toInt().coerceIn(0, 100)
    }

    /** token 化：小写、去泛化词（apk / android / permission 这类词对谱系没有区分度）。 */
    fun tokens(text: String): Set<String> =
        TOKEN_SPLIT.split(text).map { it.lowerNorm() }.filter { it.length >= 3 && it !in GENERIC_TOKENS }.toSet()

    /** 谱系相似度：模糊哈希签名相似度 与 token Jaccard 重合度 取大。 */
    fun lineageSimilarity(featureA: String, featureB: String): Int {
        val tA = tokens(featureA)
        val tB = tokens(featureB)
        val jaccard = if (tA.isEmpty() || tB.isEmpty()) {
            0
        } else {
            val inter = tA.intersect(tB).size.toDouble()
            val union = tA.union(tB).size.toDouble()
            (inter / union * 100).toInt()
        }
        val fuzzy = similarity(of(tA.sorted().joinToString(" ")), of(tB.sorted().joinToString(" ")))
        return maxOf(fuzzy, jaccard)
    }

    private fun parts(sig: String): Triple<Int, String, String>? {
        val p = sig.split(':')
        if (p.size != 3) return null
        return Triple(p[0].toIntOrNull() ?: return null, p[1], p[2])
    }
}
