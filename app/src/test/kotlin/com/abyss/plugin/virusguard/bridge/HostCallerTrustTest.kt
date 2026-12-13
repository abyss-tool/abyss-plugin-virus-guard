package com.abyss.plugin.virusguard.bridge

import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 宿主调用方信任锚（B3 —— 服务端硬门禁的判定链，纯 JVM）。
 *
 * 反例集：第三方直连 / 共享 uid / 重签名 / 冒名包 / 空摘要全拒（fail-closed）。
 */
class HostCallerTrustTest {

    private val hostPin = HostCallerTrust.HOST_PUBLISHER_SHA256
    private val hostPkgs = listOf(HostCallerTrust.HOST_PACKAGE)

    @Test
    fun `恰为宿主包集合且指纹命中 - 可信`() {
        assertTrue(HostCallerTrust.isTrustedHost(hostPkgs, listOf(hostPin)))
    }

    @Test
    fun `冒号分隔与大小写形态归一后仍命中 - 可信`() {
        val colonized = hostPin.chunked(2).joinToString(":")
        assertTrue(HostCallerTrust.isTrustedHost(hostPkgs, listOf(colonized)))
        assertTrue(HostCallerTrust.isTrustedHost(hostPkgs, listOf(hostPin.lowercase())))
        assertTrue(HostCallerTrust.isTrustedHost(hostPkgs, listOf(" $hostPin ")))
    }

    @Test
    fun `多包共享 uid - 不可信`() {
        assertFalse(HostCallerTrust.isTrustedHost(listOf("com.abyss.tools", "com.evil.app"), listOf(hostPin)))
    }

    @Test
    fun `包名不对（指纹对也不行）- 不可信`() {
        // 冒名者拿不到宿主 uid，但这里验证判定语义本身：包集合必须恰为宿主
        assertFalse(HostCallerTrust.isTrustedHost(listOf("com.abyss.evil"), listOf(hostPin)))
        assertFalse(HostCallerTrust.isTrustedHost(listOf("com.abyss.tools.impostor"), listOf(hostPin)))
    }

    @Test
    fun `指纹不命中 - 不可信`() {
        val other = "AB".repeat(32)
        assertFalse(HostCallerTrust.isTrustedHost(hostPkgs, listOf(other)))
        assertFalse(HostCallerTrust.isTrustedHost(hostPkgs, listOf(other, "cd".repeat(32))))
    }

    @Test
    fun `空摘要或空包集合 - 不可信（fail-closed 绝不猜）`() {
        assertFalse(HostCallerTrust.isTrustedHost(hostPkgs, emptyList()))
        assertFalse(HostCallerTrust.isTrustedHost(emptyList(), listOf(hostPin)))
        assertFalse(HostCallerTrust.isTrustedHost(null, listOf(hostPin)))
        assertFalse(HostCallerTrust.isTrustedHost(hostPkgs, listOf(null)))
    }

    @Test
    fun `证书字节 SHA-256 与归一化互验 - 与 Android 接线同链路`() {
        val digest = HostCallerTrust.sha256Hex("abyss-publisher-cert".toByteArray())
        assertTrue(digest.matches(Regex("^[0-9A-F]{64}$")))
        assertEquals(digest, HostCallerTrust.normalizeDigest(digest.lowercase()))
        assertEquals(null, HostCallerTrust.normalizeDigest("zz"))
    }
}
