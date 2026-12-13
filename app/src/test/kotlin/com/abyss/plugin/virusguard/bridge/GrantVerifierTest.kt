package com.abyss.plugin.virusguard.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 会话凭证校验器（B4 —— 宿主 SessionGrantIssuer 的消费侧镜像）。
 *
 * 反例集：重放 / 过期 / 跨会话 / 超 TTL / 能力不匹配 / 形态不齐全拒；
 * attach 会话登记 + 宿主死亡回收的语义与宿主 ARC-102 AC-003 同款。
 */
class GrantVerifierTest {

    private var now = 10_000_000L
    private val verifier = GrantVerifier(clock = { now })

    private fun grant(
        sessionId: String = "sess-1",
        nonce: String = "n-1",
        capability: String = VirusGuardContract.CAPABILITY_ANTIVIRUS_ENGINE_V1,
        signer: String = "AB".repeat(32),
        ttlMs: Long = 300_000,
    ) = BridgeGrant(
        callerPackage = "com.abyss.tools",
        callerSignerSha256 = signer,
        capability = capability,
        sessionId = sessionId,
        nonce = nonce,
        issuedAtEpochMs = now,
        expiryEpochMs = now + ttlMs,
        hostSignature = "abyss-host|abyss-tools-publisher|gen:1",
    )

    private fun invalid(check: GrantCheck): Pair<String, String> =
        (check as GrantCheck.Invalid).let { it.code to it.reason }

    @Test
    fun `attach 建立会话后 analyze 凭证单次可用 - 五重校验通过`() {
        assertTrue(verifier.attach(grant()) is GrantCheck.Valid)
        assertTrue(verifier.sessionAlive("sess-1"))
        val check = verifier.check(grant(sessionId = "sess-1", nonce = "n-2"))
        assertTrue(check is GrantCheck.Valid)
    }

    @Test
    fun `analyze 未 attach - E_GRANT_INVALID（会话未建立，宿主未接线即拒）`() {
        val (code, _) = invalid(verifier.check(grant(nonce = "n-x")))
        assertEquals("E_GRANT_INVALID", code)
    }

    @Test
    fun `nonce 重放 - E_GRANT_REPLAY（attach 与 analyze 各自单次）`() {
        verifier.attach(grant(nonce = "dup"))
        val (code, _) = invalid(verifier.attach(grant(nonce = "dup")))
        assertEquals("E_GRANT_REPLAY", code)

        verifier.attach(grant(nonce = "att-1"))
        assertTrue(verifier.check(grant(sessionId = "sess-1", nonce = "once")) is GrantCheck.Valid)
        val (code2, _) = invalid(verifier.check(grant(sessionId = "sess-1", nonce = "once")))
        assertEquals("E_GRANT_REPLAY", code2)
    }

    @Test
    fun `过期 - E_GRANT_EXPIRED（宿主须重新签发，绝不延期）`() {
        verifier.attach(grant(nonce = "a"))
        val stale = grant(sessionId = "sess-1", nonce = "b")
        now += 301_000
        val (code, _) = invalid(verifier.check(stale))
        assertEquals("E_GRANT_EXPIRED", code)
    }

    @Test
    fun `attach 会话过期 - E_GRANT_INVALID（会话活不过 TTL，宿主须重新 attach）`() {
        verifier.attach(grant(nonce = "a"))
        now += 301_000
        val (code, _) = invalid(verifier.check(grant(sessionId = "sess-1", nonce = "b")))
        assertEquals("E_GRANT_INVALID", code)
        assertFalse(verifier.sessionAlive("sess-1"))
    }

    @Test
    fun `TTL 超 300s 或非正 - E_GRANT_INVALID（能力可收紧不可放宽）`() {
        verifier.attach(grant(nonce = "a", ttlMs = 300_000))
        assertEquals("E_GRANT_INVALID", invalid(verifier.check(grant(sessionId = "sess-1", nonce = "b", ttlMs = 301_000))).first)
        assertEquals("E_GRANT_INVALID", invalid(verifier.check(grant(sessionId = "sess-1", nonce = "c", ttlMs = 0))).first)
    }

    @Test
    fun `能力不匹配 - E_CAPABILITY_MISMATCH（只认 antivirus-engine-v1）`() {
        val (code, reason) = invalid(verifier.attach(grant(nonce = "a", capability = "linux-runtime-v1")))
        assertEquals("E_CAPABILITY_MISMATCH", code)
        assertTrue(reason.contains("antivirus-engine-v1"))
    }

    @Test
    fun `五元组不齐或指纹形态非法 - E_GRANT_INVALID（fail-closed 不猜测）`() {
        assertEquals("E_GRANT_INVALID", invalid(verifier.attach(grant(nonce = "a", signer = "short"))).first)
        assertEquals("E_GRANT_INVALID", invalid(verifier.attach(grant(nonce = "", sessionId = ""))).first)
        val blankSig = grant(nonce = "b").copy(hostSignature = "")
        assertEquals("E_GRANT_INVALID", invalid(verifier.attach(blankSig)).first)
    }

    @Test
    fun `detach 撤销 - 会话与 nonce 收缩（在途调用即刻失效）`() {
        verifier.attach(grant(nonce = "a"))
        assertEquals(1, verifier.revoke("sess-1"))
        assertFalse(verifier.sessionAlive("sess-1"))
        assertEquals("E_GRANT_INVALID", invalid(verifier.check(grant(sessionId = "sess-1", nonce = "b"))).first)
    }

    @Test
    fun `宿主死亡回收与全量失效 - 旧 grant 不留孤儿条目`() {
        verifier.attach(grant(nonce = "a"))
        assertEquals(1, verifier.revoke("sess-1"))
        verifier.attach(grant(nonce = "b"))
        assertEquals(1, verifier.invalidateAll())
        assertFalse(verifier.sessionAlive("sess-1"))
        // 会话过期自动出表（宿主重启后旧 attach 活不过 TTL）
        verifier.attach(grant(nonce = "c"))
        now += 301_000
        assertFalse(verifier.sessionAlive("sess-1"))
    }
}
