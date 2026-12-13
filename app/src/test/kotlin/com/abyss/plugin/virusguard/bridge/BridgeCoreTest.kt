package com.abyss.plugin.virusguard.bridge

import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.engine.VerdictReport
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 跨 APK 桥接内核协议测试（N-PLG-002）—— 判定链全部真实执行，
 * 调用方信任 / grant / 引擎异常均为注入桩。
 *
 * 反例集（§8.2）：未签名直连拒、信封损坏拒、grant 缺失拒、重放拒、
 * 引擎异常不当作放行、宿主死亡会话即刻回收。
 */
class BridgeCoreTest {

    private val json = Json { ignoreUnknownKeys = true }

    private val report = VerdictReport(
        id = "r-1", target = "com.bank.update.svc", kind = TargetKind.APK,
        verdict = ThreatVerdict.MALICIOUS, confidence = 96, fusedScore = 93,
        family = "trojan", lineage = null, sha256 = "11".repeat(32),
        engines = emptyList(), signals = emptyList(), traces = emptyList(),
        whitelisted = false, durationMs = 3, createdAt = 0,
    )

    private var trusted = true
    private var now = 10_000_000L
    private val audits = mutableListOf<Triple<String, String, String>>()
    private val deaths = mutableListOf<String>()

    private val core = BridgeCore(
        verifier = GrantVerifier(clock = { now }),
        callerTrusted = { trusted },
        analyzer = { report },
        engineVersion = "0.1.0",
        clock = { now },
        onAudit = { e, s, d -> audits.add(Triple(e, s, d)) },
        onHostDeath = { deaths.add(it) },
    )

    private fun grantJson(sessionId: String = "sess-1", nonce: String = "n-${nonceSeq++}"): String =
        json.encodeToString(
            BridgeGrant.serializer(),
            BridgeGrant(
                callerPackage = "com.abyss.tools",
                callerSignerSha256 = "AB".repeat(32),
                capability = VirusGuardContract.CAPABILITY_ANTIVIRUS_ENGINE_V1,
                sessionId = sessionId,
                nonce = nonce,
                issuedAtEpochMs = now,
                expiryEpochMs = now + 300_000,
                hostSignature = "abyss-host|abyss-tools-publisher|gen:1",
            ),
        )

    private var nonceSeq = 0

    private fun envelope(sessionId: String = "sess-1", nonce: String = "e-${nonceSeq++}"): String =
        json.encodeToString(
            AnalyzeEnvelope.serializer(),
            AnalyzeEnvelope(
                grant = json.decodeFromString(BridgeGrant.serializer(), grantJson(sessionId, nonce)),
                input = ThreatInput.ofPackage("com.bank.update.svc"),
            ),
        )

    private fun ackOf(result: String): AnalyzeAck =
        json.decodeFromString(AnalyzeAck.serializer(), result)

    private fun attachOf(result: String): AttachAck =
        json.decodeFromString(AttachAck.serializer(), result)

    @Test
    fun `probe 可信调用方 - 能力与 API 版本可发现`() {
        val probe = json.decodeFromString(BridgeProbe.serializer(), core.probe())
        assertTrue(probe.ok)
        assertEquals(VirusGuardContract.CAPABILITY_ANTIVIRUS_ENGINE_V1, probe.capability)
        assertEquals(2, probe.hostApi)
        assertEquals(300, probe.grantTtlMaxSec)
    }

    @Test
    fun `未签名第三方直连 - probe 与 analyze 全拒（B3 反例）`() {
        trusted = false
        assertEquals("E_DIRECT_BIND_DENIED", ackOf(core.probe()).code)
        // 探针的失败应答也是 AnalyzeAck 形态（宿主侧人话呈现，不猜）
        assertFalse(ackOf(core.probe()).ok)
        assertEquals("E_DIRECT_BIND_DENIED", ackOf(core.analyze(envelope())).code)
    }

    @Test
    fun `attach 后 analyze - 完整报告跨 APK 返回（正向路径）`() {
        assertTrue(attachOf(core.attachHost(grantJson())).ok)
        val ack = ackOf(core.analyze(envelope()))
        assertTrue(ack.ok)
        assertEquals(ThreatVerdict.MALICIOUS, ack.report?.verdict)
        assertEquals("trojan", ack.report?.family)
        assertTrue(audits.any { it.first == "analyze" })
    }

    @Test
    fun `信封损坏 - E_BRIDGE_MALFORMED 拒绝（不猜测）`() {
        assertTrue(attachOf(core.attachHost(grantJson())).ok)
        assertEquals("E_BRIDGE_MALFORMED", ackOf(core.analyze("{not-json")).code)
    }

    @Test
    fun `grant 缺失或未 attach - E_GRANT_INVALID（宿主未接线即拒）`() {
        assertEquals("E_GRANT_INVALID", ackOf(core.analyze(envelope())).code)
    }

    @Test
    fun `grant 重放 - E_GRANT_REPLAY（nonce 单次消耗）`() {
        assertTrue(attachOf(core.attachHost(grantJson())).ok)
        val env = envelope()
        assertTrue(ackOf(core.analyze(env)).ok)
        assertEquals("E_GRANT_REPLAY", ackOf(core.analyze(env)).code)
    }

    @Test
    fun `引擎异常 - E_ENGINE_FAILED 绝不当作放行（fail-closed）`() {
        val boom = BridgeCore(
            verifier = GrantVerifier(clock = { now }),
            callerTrusted = { true },
            analyzer = { throw IllegalStateException("engine down") },
            engineVersion = "0.1.0",
            clock = { now },
        )
        assertTrue(attachOf(boom.attachHost(grantJson())).ok)
        assertEquals("E_ENGINE_FAILED", ackOf(boom.analyze(envelope())).code)
    }

    @Test
    fun `宿主死亡回收 - 会话即刻失效且不静默（A1 反例：不装作仍在守护）`() {
        assertTrue(attachOf(core.attachHost(grantJson())).ok)
        core.onHostDied("sess-1")
        assertEquals("E_GRANT_INVALID", ackOf(core.analyze(envelope())).code)
        assertEquals(listOf("sess-1"), deaths)
        assertTrue(audits.any { it.first == "host-died" })
    }

    @Test
    fun `detach - 宿主主动撤销后 analyze 拒绝`() {
        assertTrue(attachOf(core.attachHost(grantJson())).ok)
        core.detachHost("sess-1")
        assertEquals("E_GRANT_INVALID", ackOf(core.analyze(envelope())).code)
    }

    @Test
    fun `shutdown - 全部桥接会话失效（服务销毁 fail-closed）`() {
        assertTrue(attachOf(core.attachHost(grantJson())).ok)
        core.shutdown()
        assertEquals("E_GRANT_INVALID", ackOf(core.analyze(envelope())).code)
    }
}
