package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

/**
 * 内容指纹（ContentProfile）—— 多信号内容特征的最小数据模型（纯 JVM）。
 *
 * 为什么必须有这一层：
 *  现有判定信号是「包名 / 整包 SHA-256 / 签名证书」—— 这三样恰恰是重打包
 *  最容易改掉的东西。改个包名、换个应用名、用新密钥重签名，整包哈希与证书
 *  指纹同时失效，包名规则也失效，样本就从黑名单眼前走过去了。
 *
 *  内容指纹换一个锚：**APK 内部的条目本身**。
 *   - [DexEntry]：`classes*.dex` 的「条目名 + 字节数 + 内容 SHA-256」——
 *     重打包要改包名只需改 manifest 与少量字符串，DEX 主体几乎原样搬运；
 *   - [AssetEntry]：`assets/` 目录下的条目名 + 内容哈希 —— 恶意载荷、配置、
 *     脚本通常整块搬运，改名不改内容；
 *   - [componentClasses]：manifest 里注册的组件**全限定类名**集合 ——
 *     改包名必须同步改类名前缀，改不干净的克隆体会在这里露馅；
 *   - [nativeLibs]：`lib/<abi>/` 下原生库文件名集合。
 *
 *  比对是「集合交集 / 种子规模」的相似度，不是整包相等：克隆体必然与母体
 *  共享绝大多数 DEX / 资产条目，而无关应用之间不会有这种重合。
 *
 *  纪律：全部字段可缺失。取不到内容指纹（无 APK 路径 / 解析失败 / 条目为空）
 *  时引擎以「无输入」退出融合，**绝不把「不知道」当成「干净」**。
 */
@Serializable
data class DexEntry(
    /** 条目名（classes.dex / classes2.dex …）。 */
    val name: String,
    /** 条目字节数。 */
    val sizeBytes: Long,
    /** 条目内容 SHA-256（64 位 hex 小写）。 */
    val sha256: String,
)

@Serializable
data class AssetEntry(
    /** `assets/` 下的相对路径。 */
    val name: String,
    val sizeBytes: Long,
    val sha256: String,
)

@Serializable
data class ContentProfile(
    val dexEntries: List<DexEntry> = emptyList(),
    val assetEntries: List<AssetEntry> = emptyList(),
    /** manifest 注册的组件全限定类名（Activity / Service / Receiver / Provider）。 */
    val componentClasses: Set<String> = emptySet(),
    val nativeLibs: Set<String> = emptySet(),
) {
    /** DEX 条目哈希集合（比对主键之一）。 */
    val dexEntryHashes: Set<String> get() = dexEntries.map { it.sha256.lowerNorm() }.toSet()

    /** 资产条目哈希集合（比对主键之一）。 */
    val assetEntryHashes: Set<String> get() = assetEntries.map { it.sha256.lowerNorm() }.toSet()

    /** 内容条目总哈希集合（DEX ∪ 资产）—— 相似度分母的口径。 */
    val contentEntryHashes: Set<String> get() = dexEntryHashes + assetEntryHashes

    /**
     * 内容摘要：对全部条目（名 + 字节数 + 哈希）排序后取 SHA-256。
     * 稳定、可跨进程复算 —— 规则包里放的是这个值，不是整包哈希。
     */
    val contentDigest: String
        get() = sha256Hex(
            dexEntries.sortedBy { it.name }.joinToString("|") { "${it.name}:${it.sizeBytes}:${it.sha256.lowerNorm()}" } +
                "#" +
                assetEntries.sortedBy { it.name }.joinToString("|") { "${it.name}:${it.sizeBytes}:${it.sha256.lowerNorm()}" },
        )

    /** 结构摘要：组件类名排序后取 SHA-256（改包名改不干净时的第二道锚）。 */
    val structureDigest: String
        get() = sha256Hex(componentClasses.sorted().joinToString("|"))

    /** 是否有可比对的内容信号（全空 = 无输入，引擎退出融合）。 */
    val hasContent: Boolean get() = contentEntryHashes.isNotEmpty() || componentClasses.isNotEmpty()
}

/**
 * 内容指纹抽取契约。
 *
 * Android 侧由 APK 解析层实现（`ZipFile` + 条目流式哈希，不把整包读进内存）；
 * 判定内核只依赖本接口，JVM 单测用内存夹具 —— 抽取失败返回 null，引擎按
 * 「无输入」处理（fail-closed：不视为安全）。
 */
interface ContentProfileExtractor {
    fun extract(apkPath: String): ContentProfile?
}

/** 全部条目内容相同的两个 APK（重命名 / 重签名后仍可识别）判定用的最小夹具构造器。 */
object ContentProfiles {
    /** 由条目名与内容构造（夹具 / 测试用；哈希 = 内容的 SHA-256）。 */
    fun ofEntries(
        dex: Map<String, ByteArray> = emptyMap(),
        assets: Map<String, ByteArray> = emptyMap(),
        componentClasses: Set<String> = emptySet(),
        nativeLibs: Set<String> = emptySet(),
    ): ContentProfile = ContentProfile(
        dexEntries = dex.map { (name, bytes) -> DexEntry(name, bytes.size.toLong(), sha256HexBytes(bytes)) },
        assetEntries = assets.map { (name, bytes) -> AssetEntry(name, bytes.size.toLong(), sha256HexBytes(bytes)) },
        componentClasses = componentClasses,
        nativeLibs = nativeLibs,
    )
}
