package com.abyss.plugin.virusguard.pipeline

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** 文件分片存储：写入 / 读回 / 坏行跳过 / 清空。 */
class FileSignatureShardStoreTest {

    @Test
    fun `S1 - 分片写入与读回`() {
        val dir = Files.createTempDirectory("sigdb").toFile()
        val store = FileSignatureShardStore(dir)
        store.writeShard("ab", listOf(SignatureEntry("ab".repeat(32), "Family.A"), SignatureEntry("ab".repeat(31) + "cd", "Family,B")))
        assertEquals(setOf("ab"), store.shardPrefixes())
        val shard = store.readShard("ab")
        assertEquals(2, shard.size)
        assertEquals("Family_B", shard.first { it.name.startsWith("Family_") }.name, "名字里的逗号被替换，保证单行格式")
        assertTrue(store.readShard("zz").isEmpty())
        store.removeShard("ab")
        assertTrue(store.shardPrefixes().isEmpty())
    }

    @Test
    fun `S2 - 坏行跳过不污染判定`() {
        val dir = Files.createTempDirectory("sigdb").toFile()
        dir.resolve("cd.sig").writeText("# c\nnot-a-line\n${"cd".repeat(32)},Ok\nshort,Bad\n")
        val shard = FileSignatureShardStore(dir).readShard("cd")
        assertEquals(1, shard.size)
        assertEquals("Ok", shard[0].name)
    }

    @Test
    fun `S3 - 数据库查找只读命中分片`() {
        val dir = Files.createTempDirectory("sigdb").toFile()
        val store = FileSignatureShardStore(dir)
        store.writeShard("aa", listOf(SignatureEntry("aa".repeat(32), "A")))
        val db = SignatureDatabase("1.2.3", 1L, store)
        assertEquals("A", db.lookup("AA".repeat(32))?.name)
        assertEquals(null, db.lookup("ff".repeat(32)))
        assertEquals(null, db.lookup("zz"))
    }
}
