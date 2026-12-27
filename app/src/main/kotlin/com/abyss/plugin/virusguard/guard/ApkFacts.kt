package com.abyss.plugin.virusguard.guard

import java.io.File
import java.util.zip.ZipFile

/** APK 静态事实（纯 JVM 读取 zip 中央目录 + 有界内容采样，零 Android 依赖）。 */
data class ApkFacts(
    /** classesN.dex 个数。 */
    val dexCount: Int,
    /** lib/{abi}/{name}.so 个数。 */
    val nativeLibCount: Int,
    /** 资产目录里的最高香农熵（bit/byte，0..8）；无采样资产为 null。 */
    val maxPayloadEntropy: Double?,
    /** 资产伪装命中数（可执行魔数藏在双扩展名数据件里）。 */
    val assetDisguiseHits: Int,
    /** 加固 / 混淆标记命中数（libjiagu / bangcle / ijiami / apkprotect…）。 */
    val obfuscatorHits: Int,
    /** dex 内嵌 URL 条数（有界采样，上限 [ApkStaticReader.URL_SCAN_CAP]）。 */
    val embeddedUrlCount: Int,
    val fileSizeBytes: Long,
)

/**
 * APK 静态读取器（纯 JVM）：为 Gen-20 的启发式 / 熵值引擎准备真实输入 ——
 * 此前安装事件只带包名，启发式引擎只能以「无权限清单」退出，等于没跑。
 *
 * 纪律：
 *  - 只读 zip 条目与有界采样，不解析 dex 指令，不执行任何代码；
 *  - 任何条目读取失败按「该项无输入」处理（对应引擎退出融合），不中断整包；
 *  - 全程有界：熵值采样每文件最多 [ENTROPY_SAMPLE_BYTES]，URL 扫描每包最多 [URL_SCAN_BYTES]。
 */
object ApkStaticReader {

    const val ENTROPY_SAMPLE_BYTES = 64 * 1024
    const val URL_SCAN_BYTES = 8L * 1024 * 1024
    const val URL_SCAN_CAP = 500

    private val DEX_NAME = Regex("classes\\d*\\.dex")
    private val OBFUSCATOR_MARKERS = listOf(
        "libjiagu", "libdexhelper", "libbangcle", "libsecexe", "libsecshell", "libnesec",
        "ijiami", "apkprotect", "libegidra", "libshella", "libtosprotection",
    )
    private val EXECUTABLE_MAGIC = listOf(
        byteArrayOf(0x7F, 0x45, 0x4C, 0x46), // ELF
        byteArrayOf(0x4D, 0x5A), // MZ
        byteArrayOf(0x64, 0x65, 0x78, 0x0A), // dex\n
    )
    private val DISGUISE_EXTS = setOf("dat", "bin", "txt", "png", "jpg", "mp3")
    private val MEDIA_EXTS = setOf("png", "jpg", "jpeg", "webp", "mp3", "ogg", "mp4", "ttf", "otf")

    fun read(file: File): ApkFacts {
        if (!file.isFile) return ApkFacts(0, 0, null, 0, 0, 0, 0L)
        return runCatching { readZip(file) }.getOrElse { ApkFacts(0, 0, null, 0, 0, 0, file.length()) }
    }

    private fun readZip(file: File): ApkFacts {
        ZipFile(file).use { zip ->
            var dex = 0
            var native = 0
            var disguise = 0
            var obfuscator = 0
            var urls = 0
            var maxEntropy: Double? = null
            var urlBudget = URL_SCAN_BYTES
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (e.isDirectory) continue
                val lower = e.name.lowercase()
                val isDex = DEX_NAME.matches(lower)
                if (isDex) dex++
                if (lower.startsWith("lib/") && lower.endsWith(".so")) native++
                if (OBFUSCATOR_MARKERS.any { lower.contains(it) }) obfuscator++
                if (lower.startsWith("assets/")) {
                    val dot = lower.lastIndexOf('.')
                    val ext = if (dot >= 0) lower.substring(dot + 1) else ""
                    val stem = if (dot >= 0) lower.substring(0, dot) else lower
                    // 双扩展名（x.png.dat）且内容像可执行体 → 伪装
                    if (ext in DISGUISE_EXTS && stem.substringAfterLast('/').contains('.') && hasExecutableMagic(zip, e.name)) disguise++
                    if (e.size > 1_000_000L && ext !in MEDIA_EXTS) {
                        val h = readSample(zip, e.name, ENTROPY_SAMPLE_BYTES)?.let(::shannonEntropy)
                        if (h != null && (maxEntropy == null || h > maxEntropy)) maxEntropy = h
                    }
                }
                if (isDex && urlBudget > 0 && urls < URL_SCAN_CAP) {
                    urls += countUrls(zip, e.name, urlBudget)
                    urlBudget -= URL_SCAN_BYTES
                }
            }
            return ApkFacts(
                dexCount = dex,
                nativeLibCount = native,
                maxPayloadEntropy = maxEntropy,
                assetDisguiseHits = disguise,
                obfuscatorHits = obfuscator,
                embeddedUrlCount = urls.coerceAtMost(URL_SCAN_CAP),
                fileSizeBytes = file.length(),
            )
        }
    }

    private fun hasExecutableMagic(zip: ZipFile, name: String): Boolean = runCatching {
        zip.getInputStream(zip.getEntry(name)).use { input ->
            val head = ByteArray(4)
            val n = input.read(head)
            if (n <= 0) return@use false
            EXECUTABLE_MAGIC.any { magic -> n >= magic.size && head.copyOfRange(0, magic.size).contentEquals(magic) }
        }
    }.getOrDefault(false)

    /** 读至多 [limit] 字节（不足则读到 EOF）。 */
    private fun readSample(zip: ZipFile, name: String, limit: Int): ByteArray? = runCatching {
        zip.getInputStream(zip.getEntry(name)).use { input ->
            val buf = ByteArray(limit)
            var read = 0
            while (read < limit) {
                val n = input.read(buf, read, limit - read)
                if (n <= 0) break
                read += n
            }
            if (read < 1024) null else buf.copyOf(read)
        }
    }.getOrNull()

    private fun countUrls(zip: ZipFile, name: String, budget: Long): Int = runCatching {
        zip.getInputStream(zip.getEntry(name)).use { input ->
            var scanned = 0L
            var count = 0
            var carry = ByteArray(0)
            val buf = ByteArray(64 * 1024)
            while (scanned < budget && count < URL_SCAN_CAP) {
                val n = input.read(buf)
                if (n <= 0) break
                val chunk = carry + buf.copyOfRange(0, n)
                count += countOccurrences(chunk, "https://") + countOccurrences(chunk, "http://")
                carry = chunk.takeLast(8).toByteArray()
                scanned += n
            }
            count
        }
    }.getOrDefault(0)

    private fun countOccurrences(haystack: ByteArray, needle: String): Int {
        val n = needle.toByteArray(Charsets.US_ASCII)
        if (haystack.size < n.size) return 0
        var count = 0
        var i = 0
        while (i <= haystack.size - n.size) {
            if (haystack[i] == n[0]) {
                var j = 1
                while (j < n.size && haystack[i + j] == n[j]) j++
                if (j == n.size) {
                    count++
                    i += n.size
                    continue
                }
            }
            i++
        }
        return count
    }

    /** 香农熵（bit/byte）：对已知字节串的熵值可断言。 */
    fun shannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val freq = IntArray(256)
        for (b in bytes) freq[b.toInt() and 0xFF]++
        var h = 0.0
        for (f in freq) {
            if (f == 0) continue
            val p = f.toDouble() / bytes.size
            h -= p * kotlin.math.log2(p)
        }
        return h
    }
}
