package com.abyss.plugin.virusguard.bridge

import android.content.pm.PackageManager
import android.os.Binder
import android.os.Build

/**
 * Android 侧调用方信任护栏（B3 —— 与 abyss-plugin-linux 同款纪律，四仓同构）。
 *
 * `Binder.getCallingUid()` 在 **AIDL 方法体内**才是调用方真实 uid（onBind 由
 * system_server 转发调用，那里查到的是系统 uid）—— 所以校验点在每个 AIDL 入口，
 * 不在 onBind 里做 uid 判断（onBind 保留 action 校验）。
 *
 * 签名读取的 API 分支纪律：`PackageInfo.signingInfo` 字段 API 28 才存在 —— 先判
 * `Build.VERSION.SDK_INT >= 28` 再触碰新字段，26/27 直接走 `signatures` 旧字段
 * （两代字段都在 `GET_SIGNING_CERTIFICATES or GET_SIGNATURES` 双标志下可用）。
 * 只认当前签名者（apkContentsSigners / signatures）；签名历史不参与可信判定。
 *
 * 构造注入：主构造收「uid→包集合 / 包→签名摘要集」两个查询函数（纯 JVM 单测
 * 注入桩 —— 摘要已算好，判定链全部真实执行）；Android 侧经 [PackageManager]
 * 便捷构造接线。
 */
class HostCallerGuard(
    private val packagesForUid: (Int) -> List<String>?,
    private val signerDigestsOf: (String) -> List<String>,
) {

    /** Android 接线（[VirusGuardBridgeService] / 生产路径使用）。 */
    constructor(packageManager: PackageManager) : this(
        packagesForUid = { uid -> lookupPackagesForUid(packageManager, uid) },
        signerDigestsOf = { pkg -> lookupSignerDigests(packageManager, pkg) },
    )

    /** 当前 AIDL 调用方可信：uid → 包集合恰为宿主 + 签名命中发布者指纹。 */
    fun currentCallerTrusted(): Boolean =
        callerTrusted(Binder.getCallingUid())

    /** uid → 签名反查（可单测注入 uid；探测失败一律不可信，绝不猜）。 */
    fun callerTrusted(uid: Int): Boolean {
        // 双层 fail-closed：查询函数抛任何异常（提供端死亡 / RemoteException /
        // PackageManager 崩溃）一律判不可信 —— 绝不让异常穿透 Binder 线程。
        val packages = runCatching { packagesForUid(uid) }.getOrNull() ?: return false
        val digests = runCatching { packages.flatMap { signerDigestsOf(it) } }.getOrDefault(emptyList())
        return HostCallerTrust.isTrustedHost(packages, digests)
    }

    /** 可信放行；不可信抛携带错误码的 [SecurityException]（与宿主侧错误码同通道）。 */
    fun requireTrustedCaller() {
        if (!currentCallerTrusted()) {
            throw SecurityException(
                "[E_DIRECT_BIND_DENIED] 仅深渊工具主壳（同签名）可跨 APK 调用病毒拦截插件 —— 已拒绝并记审计",
            )
        }
    }
}

/** uid → 包集合查询（探测失败 = null → 不可信，fail-closed）。 */
private fun lookupPackagesForUid(packageManager: PackageManager, uid: Int): List<String>? =
    runCatching { packageManager.getPackagesForUid(uid)?.toList() }.getOrNull()

/** 包 → 当前签名者摘要集查询（[HostCallerGuard] 的 Android 接线）。 */
private fun lookupSignerDigests(packageManager: PackageManager, pkg: String): List<String> =
    currentSignerBytes(packageManager, pkg).map { HostCallerTrust.sha256Hex(it) }

/**
 * 当前签名者字节集：API ≥ 28 优先 `SigningInfo.apkContentsSigners`（为空回退
 * 旧字段）；API 26/27 只有 `signatures` 旧字段 —— signingInfo 字段访问必须留在
 * SDK_INT 分支内（26/27 上不存在，直接 getfield 抛 NoSuchFieldError）。
 */
@Suppress("DEPRECATION") // GET_SIGNATURES 全版本可用；signingInfo 字段 API 28+
private fun currentSignerBytes(packageManager: PackageManager, pkg: String): List<ByteArray> =
    runCatching {
        val info = packageManager.getPackageInfo(
            pkg,
            // 双标志并取：新版本读 SigningInfo，API 26/27 只有 signatures 字段可用
            PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES,
        )
        val current: List<ByteArray>? =
            if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners?.map { it.toByteArray() } else null
        if (!current.isNullOrEmpty()) current else info.signatures?.map { it.toByteArray() }.orEmpty()
    }.getOrDefault(emptyList())
