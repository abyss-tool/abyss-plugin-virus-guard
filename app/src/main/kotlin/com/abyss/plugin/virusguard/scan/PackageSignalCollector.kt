package com.abyss.plugin.virusguard.scan

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import com.abyss.plugin.virusguard.engine.BehaviorFlag
import com.abyss.plugin.virusguard.engine.ShieldRules
import com.abyss.plugin.virusguard.engine.ThreatInput
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlin.coroutines.coroutineContext
import kotlin.math.ln

/**
 * 已装应用信号采集器 —— 把 PackageManager 能看到的事实归一化为 [ThreatInput]。
 *
 * 只采集「声明事实」：权限清单、签名证书指纹、安装来源、DEX / 原生库数量、
 * 资产伪装、加固标记、内嵌 URL 密度、载荷熵值。行为原语只映射**声明即可确定**
 * 的三种（设备管理器绑定 / 侧载安装器寄生 / 隐藏图标）；运行期观测（短信爆发、
 * 无障碍滥用…）由守护服务随 v0.2 注入，不在采集器里臆造。
 *
 * all IO on [Dispatchers.IO]；循环内 [ensureActive] 让全盘扫描可被取消。
 */
class PackageSignalCollector(private val pm: PackageManager) {

    data class InstalledApp(val packageName: String, val label: String, val isSystem: Boolean, val apkPath: String?)

    /** 已装应用列表（第三方优先，系统应用按需包含）。 */
    fun installedApps(includeSystem: Boolean): List<InstalledApp> =
        pm.getInstalledPackages(0).map { p ->
            InstalledApp(
                packageName = p.packageName,
                label = p.applicationInfo?.loadLabel(pm)?.toString().orEmpty().ifEmpty { p.packageName },
                isSystem = (p.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM != 0,
                apkPath = p.applicationInfo?.sourceDir?.takeIf { it.isNotEmpty() },
            )
        }.filter { includeSystem || !it.isSystem }
            .sortedWith(compareBy({ it.isSystem }, { it.label.lowercase() }))

    /** 是否存在已启用的启动器入口（隐藏图标检测）。 */
    private fun hasLauncherActivity(packageName: String): Boolean = runCatching {
        val intent = android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_LAUNCHER)
        intent.`package` = packageName
        pm.queryIntentActivities(intent, 0).any { it.activityInfo.enabled && it.activityInfo.applicationInfo.enabled }
    }.getOrDefault(true)

    /** 采集单个应用的全部信号。 */
    suspend fun collect(app: InstalledApp, rules: ShieldRules, computeHash: Boolean = false): ThreatInput = withContext(Dispatchers.IO) {
        coroutineContext.ensureActive()
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_META_DATA
        val info = runCatching { pm.getPackageInfo(app.packageName, flags) }.getOrNull()
        val perms = info?.requestedPermissions?.toList().orEmpty()
        val installer = runCatching { pm.getInstallerPackageName(app.packageName) }.getOrNull()
        val certs = signingCerts(info)
        coroutineContext.ensureActive()

        val structural = app.apkPath?.let { analyzeApk(File(it), rules) } ?: Structural()
        val behaviorFlags = buildSet {
            if (perms.any { it.endsWith("BIND_DEVICE_ADMIN") }) add(BehaviorFlag.DEVICE_ADMIN_BIND)
            if (perms.any { it == "android.permission.REQUEST_INSTALL_PACKAGES" } && perms.contains("android.permission.QUERY_ALL_PACKAGES")) {
                add(BehaviorFlag.INSTALLER_PARASITE)
            }
            if (!hasLauncherActivity(app.packageName)) add(BehaviorFlag.HIDDEN_ICON)
        }
        val sha = if (computeHash && app.apkPath != null) runCatching { sha256OfFile(File(app.apkPath)) }.getOrNull() else null
        ThreatInput(
            target = app.packageName,
            kind = com.abyss.plugin.virusguard.engine.TargetKind.APK,
            packageName = app.packageName,
            installerPackage = installer,
            apkSha256 = sha,
            signerCertSha256 = certs,
            requestedPermissions = perms,
            dexCount = structural.dexCount,
            nativeLibCount = structural.nativeLibCount,
            maxPayloadEntropy = structural.maxEntropy,
            assetDisguiseHits = structural.assetDisguiseHits,
            behaviorFlags = behaviorFlags,
            embeddedUrlCount = structural.embeddedUrlCount,
            obfuscatorHits = structural.obfuscatorHits,
            fileSizeBytes = app.apkPath?.let { File(it).length() },
        )
    }

    @Suppress("DEPRECATION")
    private fun signingCerts(info: android.content.pm.PackageInfo?): List<String> {
        if (info == null) return emptyList()
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners?.toList()
        } else {
            info.signatures?.toList()
        }
        return signatures.orEmpty().map { sha256OfBytes(it.toByteArray()) }
    }

    /** APK 结构事实。 */
    private data class Structural(
        val dexCount: Int = 0,
        val nativeLibCount: Int = 0,
        val assetDisguiseHits: Int = 0,
        val obfuscatorHits: Int = 0,
        val embeddedUrlCount: Int = 0,
        val maxEntropy: Double? = null,
    )

    private fun analyzeApk(file: File, rules: ShieldRules): Structural = runCatching {
        ZipFile(file).use { zip ->
            var dex = 0
            var libs = 0
            var disguise = 0
            var obfuscators = 0
            var urls = 0
            var maxEntropy: Double? = null
            var dexRead = 0
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                val name = e.name
                val lower = name.lowercase()
                when {
                    lower.matches(Regex("classes\\d*\\.dex")) -> {
                        dex++
                        // 内嵌 URL 密度：只扫前 2 个 dex、各最多 4MB（全盘扫描的时间预算）
                        if (dexRead < 2) {
                            dexRead++
                            zip.getInputStream(e).use { input ->
                                val bytes = input.readNBytesCompat(4 * 1024 * 1024)
                                urls += countAscii(bytes, "http://") + countAscii(bytes, "https://")
                                maxEntropy = maxOf(maxEntropy ?: 0.0, shannonEntropy(bytes))
                            }
                        }
                    }
                    lower.startsWith("lib/") && lower.endsWith(".so") -> {
                        libs++
                        if (rules.obfuscatorMarkers.any { lower.contains(it.lowercase()) }) obfuscators++
                        // 原生库熵值采样（前 64KB）
                        if (maxEntropy == null || libs <= 3) {
                            zip.getInputStream(e).use { input ->
                                val sample = input.readNBytesCompat(64 * 1024)
                                maxEntropy = maxOf(maxEntropy ?: 0.0, shannonEntropy(sample))
                            }
                        }
                    }
                    lower.startsWith("assets/") && !e.isDirectory -> {
                        // 资产伪装：媒体 / 文本扩展名却是可执行魔数（PK / dex / ELF），
                        // 或直接以 dex / so / apk / jar 形态躺在 assets 里
                        val ext = lower.substringAfterLast('.', "")
                        val payloadName = ext in PAYLOAD_EXT
                        val disguisedMedia = ext in MEDIA_EXT && looksLikeExecutable(zip, e)
                        if (payloadName || disguisedMedia) disguise++
                    }
                }
            }
            Structural(dex, libs, disguise, obfuscators, urls, maxEntropy)
        }
    }.getOrDefault(Structural())

    private fun looksLikeExecutable(zip: ZipFile, entry: java.util.zip.ZipEntry): Boolean = runCatching {
        zip.getInputStream(entry).use { input ->
            val head = input.readNBytesCompat(4)
            // ZIP 魔数（PK）/ dex 魔数 / ELF 魔数
            (head.size >= 2 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte()) ||
                (head.size >= 4 && head[0] == 'd'.code.toByte() && head[1] == 'e'.code.toByte() && head[2] == 'x'.code.toByte()) ||
                (head.size >= 4 && head[0] == 0x7F.toByte() && head[1] == 'E'.code.toByte() && head[2] == 'L'.code.toByte() && head[3] == 'F'.code.toByte())
        }
    }.getOrDefault(false)

    private fun countAscii(bytes: ByteArray, needle: String): Int {
        val n = needle.toByteArray(Charsets.US_ASCII)
        var count = 0
        var i = 0
        while (i <= bytes.size - n.size) {
            var j = 0
            while (j < n.size && bytes[i + j] == n[j]) j++
            if (j == n.size) {
                count++
                i += n.size
            } else {
                i++
            }
        }
        return count
    }

    private fun shannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val freq = LongArray(256)
        bytes.forEach { freq[it.toInt() and 0xFF]++ }
        val n = bytes.size.toDouble()
        var h = 0.0
        for (f in freq) {
            if (f == 0L) continue
            val p = f / n
            h -= p * ln(p)
        }
        return h // bits / byte，上限 8
    }

    private fun sha256OfBytes(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun sha256OfFile(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(256 * 1024)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                md.update(buf, 0, read)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /** InputStream.readNBytes 在 Java 11 才有，Android API 33+ 才暴露 —— 自带兼容实现。 */
    private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (total < max) {
            val read = read(buf, 0, minOf(buf.size, max - total))
            if (read <= 0) break
            out.write(buf, 0, read)
            total += read
        }
        return out.toByteArray()
    }

    private companion object {
        val MEDIA_EXT = setOf("png", "jpg", "jpeg", "gif", "webp", "mp3", "ttf", "txt", "dat", "bin")
        val PAYLOAD_EXT = setOf("dex", "so", "apk", "jar")
    }
}
