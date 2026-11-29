package com.abyss.plugin.virusguard.engine

/**
 * 布隆过滤器 —— 哈希黑名单的 O(1) 预过滤层。
 *
 * 十万级黑名单逐条比对是线性的；布隆过滤器把「确定不在」的判定降到常数时间，
 * 「可能在」再走精确复核 —— 因此**永不漏报**（无假阴性），只有可控的假阳性率
 * （由精确比对兜住）。参数按目标误判率 1% 取 m/n ≈ 9.6、k ≈ 7。
 */
class BloomFilter private constructor(
    private val bits: LongArray,
    private val numHashes: Int,
    private val bitCount: Int,
) {
    private val mask = bitCount - 1

    fun mightContain(value: String): Boolean {
        val h1 = fnv1a64(value)
        val h2 = mix(h1) or 1L
        for (i in 0 until numHashes) {
            val combined = h1 + i * h2
            val idx = (combined xor (combined ushr 32)) and mask.toLong()
            val word = (idx ushr 6).toInt()
            val bit = (1L shl (idx and 63).toInt())
            if (bits[word] and bit == 0L) return false
        }
        return true
    }

    companion object {
        fun of(items: Collection<String>, falsePositiveRate: Double = 0.01): BloomFilter {
            val n = items.size.coerceAtLeast(1)
            var m = 64
            while (m < (-(n * kotlin.math.ln(falsePositiveRate)) / (kotlin.math.ln(2.0) * kotlin.math.ln(2.0))).toInt()) m = m shl 1
            val k = kotlin.math.round(kotlin.math.ln(2.0) * m / n).toInt().coerceIn(1, 16)
            val filter = BloomFilter(LongArray((m + 63) / 64), k, m)
            items.forEach { filter.add(it) }
            return filter
        }

        private fun fnv1a64(value: String): Long {
            var hash = -0x340d631b7bdddcdbL
            for (b in value.toByteArray(Charsets.UTF_8)) {
                hash = hash xor (b.toLong() and 0xFF)
                hash *= 0x100000001b3L
            }
            return hash
        }

        private fun mix(hash: Long): Long {
            var h = hash
            h = h xor (h ushr 33)
            h *= -0xae502812aa7333L
            h = h xor (h ushr 33)
            h *= -0x3b314601e57a13adL
            h = h xor (h ushr 33)
            return h
        }
    }

    private fun add(value: String) {
        val h1 = fnv1a64(value)
        val h2 = mix(h1) or 1L
        for (i in 0 until numHashes) {
            val combined = h1 + i * h2
            val idx = (combined xor (combined ushr 32)) and mask.toLong()
            val word = (idx ushr 6).toInt()
            val bit = (1L shl (idx and 63).toInt())
            bits[word] = bits[word] or bit
        }
    }
}
