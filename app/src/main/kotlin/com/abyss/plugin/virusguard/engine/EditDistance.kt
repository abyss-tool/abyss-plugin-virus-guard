package com.abyss.plugin.virusguard.engine

/**
 * Damerau-Levenshtein 编辑距离（最优字符串对齐变体，OSA）。
 *
 * 用途：
 *  - 仿冒包名检测（`com.whatsappb` ↔ `whatsapp`）：替换 / 插入 / 删除 / 相邻换位
 *    一次编辑即一步 —— 攻击者的 homoglyph 与字符重排都在这个距离里；
 *  - 模糊哈希签名比对。
 */
object EditDistance {
    fun distance(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length
        val n = a.length
        val m = b.length
        val prev2 = IntArray(m + 1)
        val prev = IntArray(m + 1) { it }
        val cur = IntArray(m + 1)
        for (i in 1..n) {
            cur[0] = i
            for (j in 1..m) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                var best = minOf(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) {
                    best = minOf(best, prev2[j - 2] + 1)
                }
                cur[j] = best
            }
            System.arraycopy(prev, 0, prev2, 0, m + 1)
            System.arraycopy(cur, 0, prev, 0, m + 1)
        }
        return prev[m]
    }

    /** 相似度 0..100（1 - 距离 / 较长者）；空串对空串 = 100。 */
    fun similarity(a: String, b: String): Int {
        if (a.isEmpty() && b.isEmpty()) return 100
        val longest = maxOf(a.length, b.length)
        if (longest == 0) return 100
        return ((1.0 - distance(a, b).toDouble() / longest) * 100).toInt().coerceIn(0, 100)
    }
}
