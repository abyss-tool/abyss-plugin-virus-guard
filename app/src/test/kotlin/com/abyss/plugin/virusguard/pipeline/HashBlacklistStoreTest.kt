package com.abyss.plugin.virusguard.pipeline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 哈希黑名单独立存储单测（N-VIR-003 FR-005）。
 *
 * 覆盖：内置 / 用户分离与覆盖、导入导出往返、STRICT / LENIENT 导入、装载进 checker。
 */
class HashBlacklistStoreTest {

    private val shaBuiltin = "aa" + "0".repeat(62)
    private val shaUser = "bb" + "1".repeat(62)

    @Test
    fun `user entry is findable and counted`() {
        val store = HashBlacklistStore()
        store.addUser(shaUser, "用户标记")
        assertTrue(store.contains(shaUser))
        assertEquals("用户标记", store.lookup(shaUser))
        assertEquals(1, store.userCount())
    }

    @Test
    fun `user entry overrides builtin`() {
        val store = HashBlacklistStore()
        store.addBuiltin(shaUser, "内置描述")
        store.addUser(shaUser, "用户描述")
        assertEquals("用户描述", store.lookup(shaUser))
    }

    @Test
    fun `removeUser only affects user layer`() {
        val store = HashBlacklistStore()
        store.addBuiltin(shaUser, "内置描述")
        store.addUser(shaUser, "用户描述")
        assertTrue(store.removeUser(shaUser))
        assertEquals("内置描述", store.lookup(shaUser))
    }

    @Test
    fun `lookup misses unknown and malformed`() {
        val store = HashBlacklistStore()
        store.addUser(shaUser, "用户标记")
        assertNull(store.lookup("not-a-hash"))
        assertNull(store.lookup("cc" + "2".repeat(62)))
        assertFalse(store.contains("not-a-hash"))
    }

    @Test
    fun `export is stably sorted by sha256`() {
        val store = HashBlacklistStore()
        store.addUser(shaUser, "b")
        store.addBuiltin(shaBuiltin, "a")
        val first = store.exportToText()
        val second = store.exportToText()
        assertEquals(first, second)
        assertTrue(first.indexOf(shaBuiltin) < first.indexOf(shaUser))
    }

    @Test
    fun `export then import round trips`() {
        val source = HashBlacklistStore()
        source.addUser(shaUser, "用户标记")
        source.addBuiltin(shaBuiltin, "内置")

        val target = HashBlacklistStore()
        val result = target.importFrom(source.exportToText())

        assertEquals(2, result.imported)
        assertTrue(result.skipped.isEmpty())
        assertEquals("用户标记", target.lookup(shaUser))
        assertEquals("内置", target.lookup(shaBuiltin))
    }

    @Test
    fun `strict import rejects malformed line`() {
        val store = HashBlacklistStore()
        try {
            store.importFrom("$shaUser,ok\nnot-a-hash,bad\n")
            throw AssertionError("期望抛 IllegalArgumentException")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("第 2 行"))
        }
        // fail-closed：整批不导入
        assertEquals(0, store.userCount())
    }

    @Test
    fun `lenient import skips malformed line`() {
        val store = HashBlacklistStore()
        val result = store.importFrom("$shaUser,ok\nnot-a-hash,bad\n", BlacklistImportMode.LENIENT)

        assertEquals(1, result.imported)
        assertEquals(1, result.skipped.size)
        assertTrue(store.contains(shaUser))
    }

    @Test
    fun `import ignores comments and blank lines`() {
        val store = HashBlacklistStore()
        val result = store.importFrom("# 注释\n\n$shaUser,ok\n   \n")
        assertEquals(1, result.imported)
    }

    @Test
    fun `loadInto checker enables hit`() {
        val store = HashBlacklistStore()
        store.addUser(shaUser, "恶意样本")
        val checker = HashBlacklistChecker()
        store.loadInto(checker)

        val subject = ScanSubject(
            apkPath = "/data/app/x.apk",
            sha256 = shaUser,
            packageName = "com.example.app",
            signerSha256 = "f".repeat(64),
        )
        val hits = checker.check(subject)
        assertEquals(1, hits.size)
        assertEquals(Verdict.MALICIOUS, hits.first().severity)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `add user rejects malformed sha`() {
        HashBlacklistStore().addUser("bad", "x")
    }
}
