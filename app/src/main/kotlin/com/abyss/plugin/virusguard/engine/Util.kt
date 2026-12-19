package com.abyss.plugin.virusguard.engine

import java.security.MessageDigest
import java.util.Locale

/** 分数归一：浮点 → [0, 100] 整数（引擎输出的唯一出口，杜绝越界分）。 */
internal fun clampScore(value: Double): Int = value.coerceIn(0.0, 100.0).toInt().coerceIn(0, 100)

/** SHA-256 hex（JDK MessageDigest；Android / 纯 JVM 同源可用）。 */
internal fun sha256Hex(text: String): String =
    MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

/** SHA-256 hex（字节入口 —— APK 条目流式哈希用，不把整包读进内存）。 */
internal fun sha256HexBytes(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

/**
 * Mulberry32 —— 32 位种子 PRNG。
 * 融合层的「审计噪声」用它：同一目标永远得到同一裁决（哈希种子 → 同一随机序列），
 * 这是判定引擎的核心纪律之一：**裁决可复现，噪声不随机**。
 */
class Mulberry32(seed: Int) {
    private var state: Int = seed

    fun nextDouble(): Double {
        state += 0x6D2B79F5
        var t = state
        t = (t xor (t ushr 15)) * (t or 1)
        t = t xor (t + (t xor (t ushr 7)) * (t or 61))
        return ((t xor (t ushr 14)).toLong() and 0xFFFFFFFFL) / 4294967296.0
    }

    /** [0, bound) 区间整数。 */
    fun nextInt(bound: Int): Int = (nextDouble() * bound).toInt().coerceIn(0, (bound - 1).coerceAtLeast(0))

    companion object {
        /** 取 SHA-256 hex 前 8 位作种子（经 Long 中转：无符号 32 位值可能溢出 Int）。 */
        fun seedOf(sha256Hex: String): Int = sha256Hex.take(8).toLong(16).toInt()
    }
}

/** 小写归一（Locale.ROOT： Turkish-i 问题在安全判定里不是小事）。 */
internal fun String.lowerNorm(): String = lowercase(Locale.ROOT)
