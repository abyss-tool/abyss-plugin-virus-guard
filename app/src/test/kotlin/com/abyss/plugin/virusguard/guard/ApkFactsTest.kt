package com.abyss.plugin.virusguard.guard

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** APK 静态读取器：合成 zip 夹具验证 DEX / 原生库 / 伪装 / 熵值 / URL 计数与有界纪律。 */
class ApkFactsTest {

    private fun tempApk(block: ZipOutputStream.() -> Unit): File {
        val f = File.createTempFile("facts", ".apk")
        f.deleteOnExit()
        ZipOutputStream(f.outputStream()).use(block)
        return f
    }

    private fun ZipOutputStream.entry(name: String, bytes: ByteArray) {
        putNextEntry(ZipEntry(name))
        write(bytes)
        closeEntry()
    }

    @Test
    fun `G1 - 合成 APK 的 DEX 与原生库计数`() {
        val apk = tempApk {
            entry("classes.dex", ByteArray(64))
            entry("classes2.dex", ByteArray(64))
            entry("classes3.dex", ByteArray(64))
            entry("lib/arm64-v8a/libfoo.so", ByteArray(32))
            entry("lib/armeabi-v7a/libfoo.so", ByteArray(32))
            entry("AndroidManifest.xml", ByteArray(16))
        }
        val facts = ApkStaticReader.read(apk)
        assertEquals(3, facts.dexCount)
        assertEquals(2, facts.nativeLibCount)
        assertEquals(0, facts.assetDisguiseHits)
        assertNull(facts.maxPayloadEntropy)
        assertTrue(facts.fileSizeBytes > 0)
    }

    @Test
    fun `G2 - 双扩展名数据件藏 ELF 魔数即伪装命中`() {
        val apk = tempApk {
            entry("assets/photo.png.dat", byteArrayOf(0x7F, 0x45, 0x4C, 0x46) + ByteArray(60))
            entry("assets/plain.txt", "hello".toByteArray())
        }
        val facts = ApkStaticReader.read(apk)
        assertEquals(1, facts.assetDisguiseHits)
    }

    @Test
    fun `G3 - 高熵大资产给出熵值而媒体资产不计`() {
        val random = Random(42).nextBytes(1_100_000)
        val apk = tempApk {
            entry("assets/payload.bin", random)
            entry("assets/wall.png", ByteArray(1_100_000))
        }
        val facts = ApkStaticReader.read(apk)
        val h = assertNotNull(facts.maxPayloadEntropy)
        assertTrue(h > 7.5, "熵值应接近 8：$h")
    }

    @Test
    fun `G4 - dex 内嵌 URL 计数与加固标记`() {
        val dex = "https://a.example/x https://b.example/y http://c.example/z".toByteArray() + ByteArray(64)
        val apk = tempApk {
            entry("classes.dex", dex)
            entry("lib/arm64-v8a/libjiagu.so", ByteArray(16))
        }
        val facts = ApkStaticReader.read(apk)
        assertEquals(3, facts.embeddedUrlCount)
        assertEquals(1, facts.obfuscatorHits)
    }

    @Test
    fun `G5 - 非文件或坏 zip 不抛异常而是零事实`() {
        val missing = ApkStaticReader.read(File("/nonexistent/path.apk"))
        assertEquals(0, missing.dexCount)
        val bad = File.createTempFile("bad", ".apk").apply { writeText("not a zip"); deleteOnExit() }
        assertEquals(0, ApkStaticReader.read(bad).dexCount)
    }

    @Test
    fun `G6 - 香农熵边界`() {
        assertEquals(0.0, ApkStaticReader.shannonEntropy(ByteArray(0)), 1e-9)
        assertEquals(0.0, ApkStaticReader.shannonEntropy(ByteArray(1000) { 7 }), 1e-9)
        val uniform = ApkStaticReader.shannonEntropy(ByteArray(256) { it.toByte() })
        assertEquals(8.0, uniform, 1e-9)
    }
}
