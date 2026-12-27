package com.abyss.plugin.virusguard.pipeline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 版本化分片签名库单测（N-VIR-003 FR-001/FR-002/FR-004）。
 *
 * 覆盖：命中 / 未命中、大小写不敏感、非法输入容错、按需分片加载与缓存、版本校验。
 */
class SignatureDatabaseTest {

    /** 记录 readShard 调用，验证「只加载命中分片」与缓存生效。 */
    private class CountingStore : SignatureShardStore {
        val reads = mutableListOf<String>()
        private val inner = InMemorySignatureShardStore()

        override fun shardPrefixes(): Set<String> = inner.shardPrefixes()
        override fun readShard(prefix: String): List<SignatureEntry> {
            reads += prefix
            return inner.readShard(prefix)
        }
        override fun writeShard(prefix: String, entries: List<SignatureEntry>) = inner.writeShard(prefix, entries)
        override fun removeShard(prefix: String) = inner.removeShard(prefix)
        override fun removeAll() = inner.removeAll()
    }

    private val shaAa = "aa" + "0".repeat(62)
    private val shaBb = "bb" + "0".repeat(62)

    private fun dbWith(store: SignatureShardStore): SignatureDatabase =
        SignatureDatabase(dbVersion = "1.0.0", updatedAtMs = 1_700_000_000_000L, shardStore = store)

    @Test
    fun `lookup hits entry in matching shard`() {
        val store = InMemorySignatureShardStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        val db = dbWith(store)

        val hit = db.lookup(shaAa)
        assertEquals("Trojan.Aa-1", hit?.name)
        assertEquals(Verdict.MALICIOUS, hit?.severity)
        assertTrue(db.contains(shaAa))
    }

    @Test
    fun `lookup misses unknown hash`() {
        val store = InMemorySignatureShardStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        val db = dbWith(store)

        assertNull(db.lookup(shaBb))
        assertFalse(db.contains(shaBb))
    }

    @Test
    fun `lookup is case insensitive`() {
        val store = InMemorySignatureShardStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        val db = dbWith(store)

        assertEquals("Trojan.Aa-1", db.lookup(shaAa.uppercase())?.name)
    }

    @Test
    fun `lookup tolerates malformed hash without throwing`() {
        val db = dbWith(InMemorySignatureShardStore())
        assertNull(db.lookup("not-a-hash"))
        assertNull(db.lookup(""))
    }

    @Test
    fun `lookup loads only the matching shard`() {
        val store = CountingStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        store.writeShard("bb", listOf(SignatureEntry(shaBb, "Trojan.Bb-1")))
        val db = dbWith(store)

        db.lookup(shaAa)
        assertEquals(listOf("aa"), store.reads)
    }

    @Test
    fun `shard load is cached across lookups`() {
        val store = CountingStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        val db = dbWith(store)

        db.lookup(shaAa)
        db.lookup(shaAa)
        assertEquals(listOf("aa"), store.reads)
    }

    @Test
    fun `refreshCache forces reload after update`() {
        val store = CountingStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        val db = dbWith(store)

        db.lookup(shaAa)
        db.refreshCache()
        db.lookup(shaAa)
        assertEquals(listOf("aa", "aa"), store.reads)
    }

    @Test
    fun `entryCount and shardCount reflect store`() {
        val store = InMemorySignatureShardStore()
        store.writeShard("aa", listOf(SignatureEntry(shaAa, "Trojan.Aa-1")))
        store.writeShard("bb", listOf(SignatureEntry(shaBb, "Trojan.Bb-1")))
        val db = dbWith(store)

        assertEquals(2, db.shardCount())
        assertEquals(2, db.entryCount())
    }

    @Test
    fun `shardKey derives two-char prefix case insensitively`() {
        assertEquals("aa", SignatureDatabase.shardKey(shaAa.uppercase()))
        assertEquals("bb", SignatureDatabase.shardKey(shaBb))
    }

    @Test
    fun `freshness delegates to evaluator`() {
        val db = SignatureDatabase("1.0.0", updatedAtMs = 0L, shardStore = InMemorySignatureShardStore())
        assertEquals(SignatureFreshness.UNKNOWN, db.freshness(nowMs = 1_000L).freshness)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid dbVersion rejected`() {
        SignatureDatabase("not-semver", 0L, InMemorySignatureShardStore())
    }
}
