package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

import java.net.URI
import java.util.Locale

/**
 * Gen-20 判定管线 · 核心模型
 * ==========================
 * 本文件只放纯数据类型（无 Android 依赖）：扫描目标归一化输入 [ThreatInput]、
 * 目标类型 [TargetKind]、行为原语 [BehaviorFlag] 与 URL 词法特征 [UrlFeatures]。
 *
 * 纪律：
 *  - 一切输入字段都是「可缺失」的 —— 缺失即信号不足，由融合层按 fail-closed
 *    处理（绝不把「不知道」当作「安全」）；
 *  - URL 词法特征纯字符串解析，不发任何网络请求（N-VIR-004：默认不外传）。
 */

/** 扫描目标类型。 */
@Serializable
enum class TargetKind { APK, FILE, URL }

/**
 * 行为原语 —— 安装后观测 / 静态推断得到的滥用行为最小单元。
 * 行为引擎用「原语集合 ⊇ 已知滥用序列」做序列命中，而非单点阈值。
 */
@Serializable
enum class BehaviorFlag {
    SMS_BURST,
    ACCESSIBILITY_ABUSE,
    OVERLAY_ABUSE,
    AUTO_START_CHAIN,
    CONTACT_HARVEST,
    CLIPBOARD_POLL,
    HIDDEN_ICON,
    DEVICE_ADMIN_BIND,
    SCREEN_LOCK_CAPTURE,
    INSTALLER_PARASITE,
}

/**
 * URL 词法特征（钓鱼判定的输入面）。全部为可离线计算的词法信号：
 * IP 字面量主机 / punycode / userinfo 戏法（`good.com@evil.xyz`）/
 * 子域深度 / 数字与连字符密度 / 可疑 TLD / 子域关键词 / 品牌错配。
 */
@Serializable
data class UrlFeatures(
    val host: String,
    val path: String = "",
    val hasIpLiteralHost: Boolean = false,
    val hasPunycode: Boolean = false,
    val hasAtSign: Boolean = false,
    val subdomainDepth: Int = 0,
    val digitsInHost: Int = 0,
    val hyphensInHost: Int = 0,
    val hasSuspiciousTld: Boolean = false,
    val keywordInSubdomain: Boolean = false,
    val brandMismatch: Boolean = false,
) {
    companion object {
        private val IPV4_LITERAL = Regex("^(\\d{1,3}\\.){3}\\d{1,3}$")
        private val IPV6_LITERAL = Regex("^\\[[0-9a-fA-F:]+]$")
        private val HOST_KEYWORDS = setOf(
            "login", "verify", "secure", "account", "update", "confirm", "signin",
            "wallet", "pay", "bank", "free", "gift", "bonus", "claim",
        )

        /**
         * 解析 URL 词法特征；解析失败返回 null（调用方按 fail-closed 处理）。
         * 品牌错配 = 文本中出现品牌 token，但可注册域不属于该品牌 —— 这是
         * 钓鱼站点最稳定的词法指纹之一（仿冒者可以仿外观，仿不了域名归属）。
         */
        fun parse(
            raw: String,
            brands: List<BrandProfile> = emptyList(),
            suspiciousTlds: Set<String> = emptySet(),
        ): UrlFeatures? {
            val text = raw.trim()
            if (text.isEmpty()) return null
            val withScheme = if ("://" in text) text else "http://$text"
            val afterScheme = withScheme.substringAfter("://")
            val authorityRaw = afterScheme.substringBefore('/')
            val uri = runCatching { URI(withScheme) }.getOrNull()
            var host = uri?.host?.lowercase(Locale.ROOT).orEmpty()
            if (host.isEmpty()) {
                // 手工兜底：非 ASCII / 非法字符会让 URI 构造失败，但钓鱼 URL
                // 恰恰经常是「不合规」的 —— 解析失败不能等于放行。
                val authority = authorityRaw.substringAfterLast('@')
                host = authority.substringBefore(':').lowercase(Locale.ROOT).removeSurrounding("[", "]")
            }
            if (host.isEmpty()) return null
            val path = uri?.rawPath.orEmpty().ifEmpty { afterScheme.substringAfter('/', "") }
            val labels = host.split('.').filter { it.isNotEmpty() }
            val registrable = if (labels.size >= 2) labels.takeLast(2).joinToString(".") else host
            val subdomainLabels = if (labels.size > 2) labels.dropLast(2) else emptyList()
            val lowered = text.lowercase(Locale.ROOT)
            val brandHit = brands.firstOrNull { b -> b.tokens.any { t -> lowered.contains(t.lowercase(Locale.ROOT)) } }
            val brandOwned = brandHit?.ownedDomains?.any { d ->
                val dom = d.lowercase(Locale.ROOT)
                registrable == dom || registrable.endsWith(".$dom")
            } ?: false
            return UrlFeatures(
                host = host,
                path = path,
                hasIpLiteralHost = IPV4_LITERAL.matches(host) || IPV6_LITERAL.matches(host),
                hasPunycode = host.contains("xn--"),
                hasAtSign = authorityRaw.contains('@'),
                subdomainDepth = subdomainLabels.size,
                digitsInHost = host.count { it.isDigit() },
                hyphensInHost = host.count { it == '-' },
                hasSuspiciousTld = labels.lastOrNull()?.let { it in suspiciousTlds } ?: false,
                keywordInSubdomain = subdomainLabels.any { l -> l.split('-').any { it in HOST_KEYWORDS } },
                brandMismatch = brandHit != null && !brandOwned,
            )
        }
    }
}

/**
 * 归一化扫描输入 —— 一次安装事件 / 已装应用 / 文件 / URL 的全部可用信号。
 *
 * 字段全部可缺失：采集层（PackageManager / Shizuku dumpsys / 静态解析）给
 * 什么就判什么；缺失字段对应的引擎以「无输入」退出融合，而不是记 0 分 ——
 * 这是 Gen-10 → Gen-20 的关键差异：**0 分是结论，无输入不是**。
 */
@Serializable
data class ThreatInput(
    val target: String,
    val kind: TargetKind,
    val packageName: String? = null,
    val installerPackage: String? = null,
    val apkSha256: String? = null,
    val signerCertSha256: List<String> = emptyList(),
    val requestedPermissions: List<String> = emptyList(),
    val dexCount: Int? = null,
    val nativeLibCount: Int? = null,
    val maxPayloadEntropy: Double? = null,
    val assetDisguiseHits: Int = 0,
    val behaviorFlags: Set<BehaviorFlag> = emptySet(),
    val embeddedUrlCount: Int = 0,
    val obfuscatorHits: Int = 0,
    val domainAgeDays: Int? = null,
    val urlFeatures: UrlFeatures? = null,
    val fileSizeBytes: Long? = null,
    /** 内容指纹（多信号内容特征；缺省 = 无输入，内容引擎退出融合）。 */
    val contentProfile: ContentProfile? = null,
    val userWhitelisted: Boolean = false,
    /**
     * 候选数量（E2 候选歧义）：安装事件 / 归因观测得到的候选包个数。
     * null = 未知 —— **与 ≥2 同等对待，不唯一**（fail-closed：不猜测）；
     * 仅恰好 1 时自动卸载的「候选唯一」条件才成立。
     */
    val candidateCount: Int? = null,
) {
    /** 包名：显式字段优先，APK 目标退化为 target 本身。 */
    val effectivePackage: String
        get() = packageName ?: if (kind == TargetKind.APK) target else ""

    companion object {
        fun ofPackage(packageName: String, sha256: String? = null): ThreatInput =
            ThreatInput(target = packageName, kind = TargetKind.APK, packageName = packageName, apkSha256 = sha256)

        fun ofFile(path: String, sha256: String? = null, sizeBytes: Long? = null, entropy: Double? = null): ThreatInput =
            ThreatInput(
                target = path,
                kind = TargetKind.FILE,
                apkSha256 = sha256,
                maxPayloadEntropy = entropy,
                fileSizeBytes = sizeBytes,
            )

        fun ofUrl(url: String): ThreatInput = ThreatInput(target = url, kind = TargetKind.URL)
    }
}
