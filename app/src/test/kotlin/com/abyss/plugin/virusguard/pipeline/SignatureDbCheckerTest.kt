package com.abyss.plugin.virusguard.pipeline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 特征库检查器单测（N-VIR-003，接入 N-VIR-002 管线）。
 *
 * 覆盖：命中 MALICIOUS、过期提示、未命中空返回、管线短路、未更新降级。
 */
class SignatureDbCheckerTest {

    private val shaHit = "aa" + "0".repeat(62)
    private val shaMiss = "bb" + "1".repeat(62)
    private val day = SignatureFreshnessEvaluator.MS_PER_DAY
    private val now = 100L * day

    private fun databaseWith(entrySha: String?, updatedAtMs: Long): SignatureDatabase {
        val store = InMemorySignatureShardStore()
        if (entrySha != null) {
            val prefix = SignatureDatabase.shardKey(entrySha)
            store.writeShard(prefix, listOf(SignatureEntry(entrySha, "Trojan.Test-1")))
        }
        return SignatureDatabase("1.0.0", updatedAtMs, store)
    }

    private fun subject(sha: String) = ScanSubject(
        apkPath = "/data/app/x.apk",
        sha256 = sha,
        packageName = "com.example.app",
        signerSha256 = "f".repeat(64),
    )

    /** 记录是否被调用的后继 checker，用于验证 MALICIOUS 短路。 */
    private class SpyChecker : VerdictChecker {
        var called = false
        override val priority = 20
        override val name = "spy"
        override fun check(subject: ScanSubject): List<VerdictReason> {
            called = true
            return emptyList()
        }
    }

    @Test
    fun `hit returns malicious reason`() {
        val checker = SignatureDbChecker(databaseWith(shaHit, now - day), { now })
        val hits = checker.check(subject(shaHit))
        assertEquals(1, hits.size)
        assertEquals(Verdict.MALICIOUS, hits.first().severity)
        assertTrue(hits.first().source.startsWith("signature-db:"))
    }

    @Test
    fun `expired database adds unknown hint`() {
        val checker = SignatureDbChecker(databaseWith(null, now - 45 * day), { now })
        val hits = checker.check(subject(shaMiss))
        assertEquals(1, hits.size)
        assertEquals(Verdict.UNKNOWN, hits.first().severity)
        assertEquals("signature-db:stale", hits.first().source)
    }

    @Test
    fun `never updated database adds unknown hint`() {
        val checker = SignatureDbChecker(databaseWith(null, 0L), { now })
        val hits = checker.check(subject(shaMiss))
        assertEquals(1, hits.size)
        assertEquals(Verdict.UNKNOWN, hits.first().severity)
    }

    @Test
    fun `miss on fresh database returns empty`() {
        val checker = SignatureDbChecker(databaseWith(shaHit, now - day), { now })
        assertTrue(checker.check(subject(shaMiss)).isEmpty())
    }

    @Test
    fun `pipeline short circuits on signature hit`() {
        val dbChecker = SignatureDbChecker(databaseWith(shaHit, now - day), { now })
        val spy = SpyChecker()
        val pipeline = VerdictPipeline(listOf(dbChecker, spy))

        val report = pipeline.scan(subject(shaHit))
        assertEquals(Verdict.MALICIOUS, report.verdict)
        assertFalse("MALICIOUS 命中应短路后续 checker", spy.called)
    }

    @Test
    fun `pipeline reports unknown on miss with no other signal`() {
        val dbChecker = SignatureDbChecker(databaseWith(shaHit, now - day), { now })
        val pipeline = VerdictPipeline(listOf(dbChecker))

        assertEquals(Verdict.UNKNOWN, pipeline.scan(subject(shaMiss)).verdict)
    }
}
