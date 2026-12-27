package com.abyss.plugin.virusguard.guard

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.PackageInfo
import android.os.Build
import android.view.accessibility.AccessibilityManager
import com.abyss.plugin.virusguard.engine.BehaviorFlag
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.pipeline.ScanSubject
import java.io.File
import java.security.MessageDigest

/**
 * APK 采集层（Android）：把 PackageManager / DevicePolicyManager / AccessibilityManager 的事实与
 * APK 静态读取（[ApkStaticReader]）汇成 Gen-20 的 [ThreatInput] 与宿主管线的 [ScanSubject]。
 *
 * 行为原语只填**运行态观测事实**（无障碍服务已启用 / 设备管理器已激活 / 无桌面图标），
 * 不把清单声明重复计入（权限组合由启发式引擎按权限清单打分，重复计入会双算）。
 * 任何一步读取失败按「该项无输入」处理（对应引擎退出融合），不中断采集。
 */
class ApkCollector(private val context: Context) {

    data class Collected(
        val packageName: String,
        val appLabel: String,
        val apkPath: String,
        val apkSizeBytes: Long,
        val firstInstallTime: Long,
        val isSystem: Boolean,
        val installerPackage: String?,
        val requestedPermissions: Set<String>,
        val signerSha256List: List<String>,
        val apkSha256: String?,
        val input: ThreatInput,
        val subject: ScanSubject?,
        val risk: GuardRisk.Assessment,
    )

    fun collect(packageName: String, installerOverride: String? = null, deep: Boolean = true): Collected? {
        val pm = context.packageManager
        val info = runCatching { pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS or signingFlags()) }
            .getOrNull() ?: return null
        val perms = info.requestedPermissions?.toSet().orEmpty()
        val source = info.applicationInfo?.sourceDir?.takeIf { it.isNotBlank() } ?: return null
        val file = File(source)
        val signers = signerDigests(info)
        val installer = installerOverride ?: runCatching { pm.getInstallerPackageName(packageName) }.getOrNull()
        val a11y = hasEnabledAccessibilityService(packageName)
        val admin = isActiveDeviceAdmin(packageName)
        val hiddenIcon = !hasLauncherActivity(packageName)

        val facts = if (deep) ApkStaticReader.read(file) else null
        val sha = if (deep) sha256(file) else null

        val flags = buildSet {
            if (a11y) add(BehaviorFlag.ACCESSIBILITY_ABUSE)
            if (admin) add(BehaviorFlag.DEVICE_ADMIN_BIND)
            if (hiddenIcon) add(BehaviorFlag.HIDDEN_ICON)
        }
        val input = ThreatInput(
            target = packageName,
            kind = TargetKind.APK,
            packageName = packageName,
            installerPackage = installer,
            apkSha256 = sha,
            signerCertSha256 = signers,
            requestedPermissions = perms.toList(),
            dexCount = facts?.dexCount,
            nativeLibCount = facts?.nativeLibCount,
            maxPayloadEntropy = facts?.maxPayloadEntropy,
            assetDisguiseHits = facts?.assetDisguiseHits ?: 0,
            behaviorFlags = flags,
            embeddedUrlCount = facts?.embeddedUrlCount ?: 0,
            obfuscatorHits = facts?.obfuscatorHits ?: 0,
            fileSizeBytes = file.length(),
            candidateCount = 1,
        )
        val subject = sha?.let {
            ScanSubject(
                apkPath = source,
                sha256 = it,
                packageName = packageName,
                signerSha256 = signers.firstOrNull().orEmpty(),
                fileSizeBytes = file.length(),
                installSource = if (installerOverride != null) "broadcast" else "manual",
                requestedPermissions = perms,
            )
        }
        val risk = GuardRisk.assess(packageName, perms, hasAccessibilityService = a11y, isDeviceAdmin = admin)
        return Collected(
            packageName = packageName,
            appLabel = runCatching {
                val appInfo = info.applicationInfo ?: return@runCatching packageName
                pm.getApplicationLabel(appInfo).toString()
            }.getOrDefault(packageName),
            apkPath = source,
            apkSizeBytes = file.length(),
            firstInstallTime = info.firstInstallTime,
            isSystem = ((info.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0,
            installerPackage = installer,
            requestedPermissions = perms,
            signerSha256List = signers,
            apkSha256 = sha,
            input = input,
            subject = subject,
            risk = risk,
        )
    }

    /** 第三方应用包名（-3 语义；零 shell，直接 PackageManager）。 */
    fun thirdPartyPackages(): List<Collected> {
        val pm = context.packageManager
        val pkgs = pm.getInstalledPackages(0)
            .filter { ((it.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .sortedByDescending { it.firstInstallTime }
            .map { it.packageName }
        return pkgs.mapNotNull { collect(it, deep = false) }
    }

    private fun signingFlags(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES
        else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES

    private fun signerDigests(info: PackageInfo): List<String> {
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners?.toList().orEmpty()
        } else {
            @Suppress("DEPRECATION") info.signatures?.toList().orEmpty()
        }
        return signers.mapNotNull { sig -> runCatching { sha256Bytes(sig.toByteArray()) }.getOrNull() }
    }

    private fun hasEnabledAccessibilityService(packageName: String): Boolean = runCatching {
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .any { it.resolveInfo.serviceInfo.packageName == packageName }
    }.getOrDefault(false)

    private fun isActiveDeviceAdmin(packageName: String): Boolean = runCatching {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        dpm.activeAdmins?.any { it.packageName == packageName } == true
    }.getOrDefault(false)

    private fun hasLauncherActivity(packageName: String): Boolean = runCatching {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(packageName)
        pm.queryIntentActivities(intent, 0).isNotEmpty()
    }.getOrDefault(true)

    companion object {
        fun sha256(file: File): String? = runCatching {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(256 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    digest.update(buffer, 0, read)
                }
            }
            toHex(digest.digest())
        }.getOrNull()

        fun sha256Bytes(bytes: ByteArray): String = toHex(MessageDigest.getInstance("SHA-256").digest(bytes))

        private fun toHex(bytes: ByteArray): String {
            val hex = "0123456789abcdef"
            val out = CharArray(bytes.size * 2)
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                out[i * 2] = hex[v ushr 4]
                out[i * 2 + 1] = hex[v and 0x0F]
            }
            return String(out)
        }

    }
}
