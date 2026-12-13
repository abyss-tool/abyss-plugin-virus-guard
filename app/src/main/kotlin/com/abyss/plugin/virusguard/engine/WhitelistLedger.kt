package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

/**
 * 病毒白名单单一事实源（N-WL-001）—— 签名证书为主键的可信账本，纯 JVM 可单测。
 *
 * 为什么必须换掉 `ThreatInput.userWhitelisted: Boolean`：
 * 布尔入参由调用方随意传入，是**可被伪造的信任依据**（任何代码路径把它置 true
 * 都等于加白）。账本语义把信任锚从「调用方自报」换到「签名证书 SHA-256 主键」：
 *
 *  - 主键 = 签名证书指纹（64 位 hex）：改包名 / 改应用名 / 重签名蹭白全部失效；
 *  - 包名仅作辅助键：同证书包名迁移（应用改名升级）走「自动迁移 + 审计」，
 *    签名变更即失配降为普通应用；
 *  - 每条带 `scopes`（豁免作用域）+ 单调 `generation` + 来源 / 时间 / 规则世代：
 *    白名单快照可比对代际（三消费方一致率），移出后消费方按代际立即可见；
 *  - 取不到签名证书的存量条目（legacy 包名白名单）迁移为 `needsConfirm`：
 *    **不自动放行也不自动丢弃** —— 列出「需重新确认」，不授予任何 scope。
 *
 * 硬短路的位置在融合器之前（[Gen20Pipeline.analyze]）：命中 SCAN_EXEMPT
 * 即返回 EXEMPT 语义的 CLEAN 报告，不受档位 / 置信度 / 云查 / 候选归因影响。
 */
@Serializable
enum class WhitelistScope {
    /** 扫描判定豁免：融合器之前短路，不进入任何引擎。 */
    SCAN_EXEMPT,

    /** 自动处置豁免：即使决定性证据命中 + 自动处置档开启，也不自动卸载。 */
    AUTO_ACTION_EXEMPT,
}

/** 白名单条目（不可变；变更 = 删除 + 新增，generation 递增）。 */
@Serializable
data class WhitelistEntry(
    /** 主键：签名证书 SHA-256（64 位 hex，大写归一）；null = 待确认（不授予任何 scope）。 */
    val signerCertSha256: String? = null,
    /** 辅助键：包名（展示与迁移用，不单独参与判定）。 */
    val packageName: String,
    /** 豁免作用域（待确认条目恒为空集）。 */
    val scopes: Set<WhitelistScope> = DEFAULT_SCOPES,
    /** 来源审计（user / host-issued / legacy-migrate…）。 */
    val source: String = "user",
    val addedAt: Long,
    /** 加白时点的规则世代（误杀追溯：哪一代规则曾被豁免）。 */
    val ruleGeneration: Long = 0,
) {
    /** 已确认（证书绑定）才可授予豁免。 */
    val confirmed: Boolean get() = signerCertSha256 != null

    init {
        if (signerCertSha256 != null) {
            require(WhitelistLedger.isCertSha256(signerCertSha256)) {
                "signerCertSha256 应为 64 位 hex → $signerCertSha256（fail-closed：拒绝形状不明的证书指纹）"
            }
        }
        if (!confirmed) {
            require(scopes.isEmpty()) { "待确认条目不得授予任何豁免作用域（N-WL-001 迁移纪律）" }
        }
    }

    companion object {
        /** 默认双 scope（用户显式加白 = 判定与自动处置双豁免）。 */
        val DEFAULT_SCOPES: Set<WhitelistScope> = setOf(WhitelistScope.SCAN_EXEMPT, WhitelistScope.AUTO_ACTION_EXEMPT)
    }
}

/** 白名单快照 —— 经跨 APK 通道下发给消费方的可验签载体（代际随每次变更递增）。 */
@Serializable
data class WhitelistSnapshot(
    /** 单调代际：三消费方（宿主 / 插件 / 特权侧）一致率的比对锚。 */
    val generation: Long,
    val issuedAt: Long,
    val entries: List<WhitelistEntry>,
)

/** 账本：插件侧唯一写入点，跨 APK 桥 / 判定管线只读快照。 */
class WhitelistLedger(private val clock: () -> Long = System::currentTimeMillis) {

    private val lock = Any()

    /** key = 归一化证书指纹；待确认条目 key = `pkg:<包名>`（不与证书空间冲突）。 */
    private val entries = LinkedHashMap<String, WhitelistEntry>()

    private var gen: Long = 0

    /** 当前代际（快照比对锚；测试可观测，生产只读）。 */
    val generation: Long get() = synchronized(lock) { gen }

    /**
     * 按证书加白（用户显式决策）：同证书已存在时执行「包名迁移 + 审计」
     * （应用改名升级，签名不变 → 信任延续，包名字段被替换）。
     */
    fun addByCertificate(
        certSha256: String,
        packageName: String,
        scopes: Set<WhitelistScope> = WhitelistEntry.DEFAULT_SCOPES,
        source: String = "user",
        ruleGeneration: Long = 0,
    ): WhitelistEntry {
        val cert = WhitelistLedger.normalizeCert(certSha256)
            ?: throw IllegalArgumentException("signerCertSha256 应为 64 位 hex → $certSha256（fail-closed）")
        return synchronized(lock) {
            val entry = WhitelistEntry(
                signerCertSha256 = cert,
                packageName = packageName,
                scopes = scopes,
                source = source,
                addedAt = clock(),
                ruleGeneration = ruleGeneration,
            )
            entries[cert] = entry
            gen += 1
            entry
        }
    }

    /**
     * 存量迁移（N-WL-001）：legacy 只按包名的条目取不到签名证书 ——
     * 登记 `needsConfirm`，不自动放行也不自动丢弃（UI 列出「需重新确认的 N 条」）。
     */
    fun importLegacyPackage(packageName: String, source: String = "legacy-migrate", ruleGeneration: Long = 0): WhitelistEntry =
        synchronized(lock) {
            val entry = WhitelistEntry(
                signerCertSha256 = null,
                packageName = packageName,
                scopes = emptySet(),
                source = source,
                addedAt = clock(),
                ruleGeneration = ruleGeneration,
            )
            entries["pkg:$packageName"] = entry
            gen += 1
            entry
        }

    /** 移出（按证书）：即刻撤销其全部豁免；消费方按代际在下一次判定前重查。 */
    fun removeByCertificate(certSha256: String): Boolean {
        val cert = WhitelistLedger.normalizeCert(certSha256) ?: return false
        return synchronized(lock) {
            val removed = entries.remove(cert) != null
            if (removed) gen += 1
            removed
        }
    }

    /** 移出（按包名）：证书条目与待确认条目一并移除（同包名多证书同删）。 */
    fun removeByPackage(packageName: String): Boolean = synchronized(lock) {
        val before = entries.size
        entries.entries.removeIf { it.value.packageName == packageName }
        val removed = entries.size != before
        if (removed) gen += 1
        removed
    }

    /** 全部条目（审计 / UI 列表用；顺序 = 写入序）。 */
    fun all(): List<WhitelistEntry> = synchronized(lock) { entries.values.toList() }

    /** 待确认条目数（迁移完整性的 UI 指标：「需重新确认的 N 条」）。 */
    fun pendingConfirmCount(): Int = synchronized(lock) { entries.values.count { !it.confirmed } }

    /**
     * 豁免查询（判定用，fail-closed）：
     *  - 证书条目：证书指纹精确命中才返回其 scopes（包名不匹配不返回 —— 冒名包
     *    拿别人的证书进不来，证书条目的包名迁移走 addByCertificate 显式迁移）；
     *  - 待确认条目：恒返回空集 —— 未确认不豁免。
     */
    fun exemptScopesFor(signerCertSha256: String?, packageName: String): Set<WhitelistScope> {
        val cert = WhitelistLedger.normalizeCert(signerCertSha256) ?: return emptySet()
        return synchronized(lock) {
            val entry = entries[cert] ?: return@synchronized emptySet()
            if (entry.packageName == packageName) entry.scopes else emptySet()
        }
    }

    /** 生成快照（跨 APK 下发 / 三消费方代际比对的事实载体）。 */
    fun snapshot(): WhitelistSnapshot = synchronized(lock) {
        WhitelistSnapshot(generation = gen, issuedAt = clock(), entries = entries.values.toList())
    }

    companion object {
        private val CERT_64HEX = Regex("^[0-9A-F]{64}$")

        /** 冒号 / 空白分隔的指纹归一为 64 位大写 hex；非法形态返回 null（fail-closed）。 */
        fun normalizeCert(raw: String?): String? {
            val compact = raw?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase() ?: return null
            return if (CERT_64HEX.matches(compact)) compact else null
        }

        fun isCertSha256(raw: String?): Boolean = normalizeCert(raw) != null
    }
}
