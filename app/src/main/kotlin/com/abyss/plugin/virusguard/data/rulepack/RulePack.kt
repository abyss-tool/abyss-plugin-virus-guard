package com.abyss.plugin.virusguard.data.rulepack

import com.abyss.plugin.virusguard.engine.BehaviorFlag
import com.abyss.plugin.virusguard.engine.BrandProfile
import com.abyss.plugin.virusguard.engine.BuiltInRules
import com.abyss.plugin.virusguard.engine.BehaviorSequence
import com.abyss.plugin.virusguard.engine.DetonationRule
import com.abyss.plugin.virusguard.engine.FamilyProfile
import com.abyss.plugin.virusguard.engine.PermissionCombo
import com.abyss.plugin.virusguard.engine.ShieldRules
import com.abyss.plugin.virusguard.engine.TokenRule
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * 规则包（abyss-rulepack-v1）—— 特征库的传输形态。
 *
 * 「引擎月更，特征库日更」的工程落点：规则是数据，经补丁通道下发，
 * **每一条外部规则都必须通过 [MinisignVerifier] 验签** 才进入判定管线；
 * 验签失败 = 整包拒绝（绝不部分应用 —— 半套规则比没有规则更危险）。
 * 内置种子 [BuiltInRules] 随 APK 签名受信，无需二次验签。
 */
object RulePackSchema {
    const val ID: String = "abyss-rulepack-v1"
}

/** 规则包校验 / 解析失败（fail-closed：调用方不得继续使用该包）。 */
class RulePackException(message: String, cause: Throwable? = null) : Exception(message, cause)

@Serializable
data class TokenRuleJson(val pattern: String, val family: String, val weight: Double = 1.0)

@Serializable
data class PermissionComboJson(
    val name: String,
    @SerialName("anyOf") val anyOf: List<String> = emptyList(),
    @SerialName("allOf") val allOf: List<String>,
    val points: Int,
    val label: String,
)

@Serializable
data class BehaviorSequenceJson(
    val name: String,
    val flags: List<String>,
    val points: Int,
    val family: String,
)

@Serializable
data class DetonationRuleJson(
    val name: String,
    val requires: List<String> = emptyList(),
    @SerialName("requiresAnyPermission") val requiresAnyPermission: List<String> = emptyList(),
    @SerialName("requiresAllPermissions") val requiresAllPermissions: List<String> = emptyList(),
    val points: Int,
    val family: String? = null,
    val trace: String,
)

@Serializable
data class BrandProfileJson(
    val name: String,
    val tokens: List<String>,
    @SerialName("ownedDomains") val ownedDomains: List<String> = emptyList(),
    @SerialName("ownedPackages") val ownedPackages: List<String> = emptyList(),
)

@Serializable
data class FamilyProfileJson(val family: String, val templates: List<String>)

@Serializable
data class RulePackJson(
    val schema: String = RulePackSchema.ID,
    val id: String,
    val name: String,
    val version: String,
    val desc: String = "",
    val entries: Int? = null,
    @SerialName("packageNameBlocklist") val packageNameBlocklist: List<String> = emptyList(),
    @SerialName("packageNameWatchlist") val packageNameWatchlist: List<String> = emptyList(),
    @SerialName("hashBlocklist") val hashBlocklist: List<String> = emptyList(),
    @SerialName("hashFamilies") val hashFamilies: Map<String, String> = emptyMap(),
    @SerialName("certBlocklist") val certBlocklist: List<String> = emptyList(),
    @SerialName("certTrustlist") val certTrustlist: List<String> = emptyList(),
    @SerialName("trustedInstallers") val trustedInstallers: List<String> = emptyList(),
    @SerialName("tokenRules") val tokenRules: List<TokenRuleJson> = emptyList(),
    @SerialName("permissionCombos") val permissionCombos: List<PermissionComboJson> = emptyList(),
    @SerialName("behaviorSequences") val behaviorSequences: List<BehaviorSequenceJson> = emptyList(),
    @SerialName("detonationRules") val detonationRules: List<DetonationRuleJson> = emptyList(),
    @SerialName("suspiciousTlds") val suspiciousTlds: List<String> = emptyList(),
    @SerialName("brandProfiles") val brandProfiles: List<BrandProfileJson> = emptyList(),
    @SerialName("familyProfiles") val familyProfiles: List<FamilyProfileJson> = emptyList(),
    @SerialName("obfuscatorMarkers") val obfuscatorMarkers: List<String> = emptyList(),
)

/** 规则包编解码：JSON ⇄ [ShieldRules]；非法字段（坏正则 / 未知行为原语）即拒绝整包。 */
object RulePackCodec {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    fun parse(text: String): RulePackJson {
        val pack = runCatching { json.decodeFromString(RulePackJson.serializer(), text) }
            .getOrElse { throw RulePackException("规则包 JSON 解析失败：${it.message}", it) }
        if (pack.schema != RulePackSchema.ID) throw RulePackException("规则包 schema 非法：${pack.schema}")
        if (!SEMVER.matches(pack.version)) throw RulePackException("规则包 version 非 SemVer：${pack.version}")
        return pack
    }

    fun toJson(pack: RulePackJson): String = json.encodeToString(RulePackJson.serializer(), pack)

    fun toRules(pack: RulePackJson): ShieldRules = runCatching {
        ShieldRules(
            packageNameBlocklist = pack.packageNameBlocklist.toSet(),
            packageNameWatchlist = pack.packageNameWatchlist.toSet(),
            hashBlocklist = pack.hashBlocklist.map { it.lowercase() }.toSet(),
            hashFamilies = pack.hashFamilies.mapKeys { it.key.lowercase() },
            certBlocklist = pack.certBlocklist.map { it.lowercase() }.toSet(),
            certTrustlist = pack.certTrustlist.map { it.lowercase() }.toSet(),
            trustedInstallers = pack.trustedInstallers.toSet(),
            tokenRules = pack.tokenRules.map { TokenRule(Regex(it.pattern, RegexOption.IGNORE_CASE), it.family, it.weight) },
            permissionCombos = pack.permissionCombos.map { PermissionCombo(it.name, it.anyOf, it.allOf, it.points, it.label) },
            behaviorSequences = pack.behaviorSequences.map {
                BehaviorSequence(it.name, it.flags.map { f -> enumOrThrow<BehaviorFlag>(f) }.toSet(), it.points, it.family)
            },
            detonationRules = pack.detonationRules.map {
                DetonationRule(
                    it.name, it.requires.map { f -> enumOrThrow<BehaviorFlag>(f) }.toSet(),
                    it.requiresAnyPermission, it.requiresAllPermissions, it.points, it.family, it.trace,
                )
            },
            suspiciousTlds = pack.suspiciousTlds.toSet(),
            brandProfiles = pack.brandProfiles.map { BrandProfile(it.name, it.tokens, it.ownedDomains, it.ownedPackages) },
            familyProfiles = pack.familyProfiles.map { FamilyProfile(it.family, it.templates) },
            obfuscatorMarkers = pack.obfuscatorMarkers,
        )
    }.getOrElse { throw RulePackException("规则包字段非法：${it.message}", it) }

    /** 合并：集合取并、列表拼接、映射合并（包覆盖基础）。 */
    fun merge(base: ShieldRules, pack: ShieldRules): ShieldRules = ShieldRules(
        packageNameBlocklist = base.packageNameBlocklist + pack.packageNameBlocklist,
        packageNameWatchlist = base.packageNameWatchlist + pack.packageNameWatchlist,
        hashBlocklist = base.hashBlocklist + pack.hashBlocklist,
        hashFamilies = base.hashFamilies + pack.hashFamilies,
        certBlocklist = base.certBlocklist + pack.certBlocklist,
        certTrustlist = base.certTrustlist + pack.certTrustlist,
        trustedInstallers = base.trustedInstallers + pack.trustedInstallers,
        tokenRules = base.tokenRules + pack.tokenRules,
        permissionCombos = base.permissionCombos + pack.permissionCombos,
        behaviorSequences = base.behaviorSequences + pack.behaviorSequences,
        detonationRules = base.detonationRules + pack.detonationRules,
        suspiciousTlds = base.suspiciousTlds + pack.suspiciousTlds,
        brandProfiles = base.brandProfiles + pack.brandProfiles,
        familyProfiles = base.familyProfiles + pack.familyProfiles,
        obfuscatorMarkers = base.obfuscatorMarkers + pack.obfuscatorMarkers,
    )

    private val SEMVER = Regex("^\\d+\\.\\d+\\.\\d+$")

    private inline fun <reified T : Enum<T>> enumOrThrow(name: String): T =
        runCatching { enumValueOf<T>(name) }.getOrElse { throw IllegalArgumentException("未知枚举值 $name") }
}

/** 规则包字节来源（assets / 补丁缓存目录 / 测试内存），按名字取包内容与其签名。 */
fun interface PackSource {
    /** 返回 `name` 对应的字节；不存在返回 null。签名文件按 `name.minisig` 约定读取。 */
    fun read(name: String): ByteArray?
}

/**
 * 规则包仓库：内置种子 + 验签通过的外部包。
 * 任何一包验签失败都整包拒绝并如实上报，**绝不静默跳过**（否则用户以为受规则保护而实际没有）。
 */
class RulePackRepository(
    private val verifier: MinisignVerifier = MinisignVerifier(TrustAnchors.CHANNEL_PUBLIC_KEY),
    private val source: PackSource = PackSource { null },
) {
    class Loaded(val rules: ShieldRules, val packs: List<RulePackJson>, val rejected: List<Pair<String, String>>)

    /** 加载 names 指定的全部规则包并与内置种子合并；被拒的包记录在 [Loaded.rejected]。 */
    fun load(names: List<String>, base: ShieldRules = BuiltInRules.RULES): Loaded {
        val accepted = mutableListOf<RulePackJson>()
        val rejected = mutableListOf<Pair<String, String>>()
        var rules = base
        for (name in names) {
            val outcome = loadVerified(name)
            outcome.fold(
                onSuccess = { pack ->
                    accepted += pack
                    rules = RulePackCodec.merge(rules, RulePackCodec.toRules(pack))
                },
                onFailure = { rejected += name to (it.message ?: it.javaClass.simpleName) },
            )
        }
        return Loaded(rules, accepted, rejected)
    }

    fun loadVerified(name: String): Result<RulePackJson> = runCatching {
        val bytes = source.read(name) ?: throw RulePackException("规则包不存在：$name")
        val signature = source.read("$name.minisig")?.decodeToString() ?: throw RulePackException("规则包缺少签名：$name.minisig")
        if (!verifier.verify(signature, bytes)) throw RulePackException("规则包验签失败：$name（公钥不匹配或内容被改）")
        RulePackCodec.parse(bytes.decodeToString())
    }
}
