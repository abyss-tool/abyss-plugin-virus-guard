package com.abyss.plugin.virusguard.pipeline

/**
 * 判定检查器统一接口（N-VIR-002 FR-004）。
 *
 * 管线按 [priority] 升序执行：allowlist(5) → blacklist(10) → signature-db(15) →
 * local-rules(20) → cloud(30)，一旦有 MALICIOUS 命中即短路；每个检查器可返回 0..N 个
 * [VerdictReason]。实现必须是纯 JVM：IO 由调用方在管线外完成。
 */
interface VerdictChecker {
    /** 执行优先级，越小越先跑。MALICIOUS 命中后后续优先级不会执行。 */
    val priority: Int

    /** 检查器可读名，用于审计。 */
    val name: String

    /**
     * 对 [subject] 执行检查，返回命中的理由列表（空表示无命中）。
     * 不应抛异常；若自身数据源不可用（如云连接失败），应返回一条 severity=UNKNOWN
     * 且 source 带 "unavailable" 标识的 VerdictReason。
     */
    fun check(subject: ScanSubject): List<VerdictReason>
}

/**
 * 待扫描对象（N-VIR-002）。管线不做任何 IO，所有字段由调用方准备好后传入，
 * 保证判定逻辑 100% 纯 JVM 可单测。
 */
data class ScanSubject(
    /** 待扫描 APK/文件路径，仅用于审计日志展示，不参与判定。 */
    val apkPath: String,
    /** SHA-256 摘要，64 字符小写十六进制；哈希黑名单主要匹配键。 */
    val sha256: String,
    /** 包名（Android APK）；普通文件可为空字符串。 */
    val packageName: String,
    /** 签名证书 SHA-256 摘要（v2/v3 signer 优先），未签可为空。 */
    val signerSha256: String,
    /** 文件大小字节；用于本地启发式规则阈值判定。 */
    val fileSizeBytes: Long = 0L,
    /** 安装来源（"install-session"/"broadcast"/"manual"），供审计。 */
    val installSource: String = "unknown",
    /** 应用清单声明的权限全集（Android APK；普通文件为空集）。 */
    val requestedPermissions: Set<String> = emptySet(),
) {
    init {
        require(sha256.length == 64 && sha256.all { it in '0'..'9' || it in 'a'..'f' }) {
            "sha256 必须为 64 字符小写十六进制：$sha256"
        }
        require(signerSha256.isEmpty() ||
            (signerSha256.length == 64 && signerSha256.all { it in '0'..'9' || it in 'a'..'f' })) {
            "signerSha256 非空时必须为 64 字符小写十六进制：$signerSha256"
        }
        require(fileSizeBytes >= 0) { "fileSizeBytes 必须非负" }
    }
}

/**
 * 信任判定管线（N-VIR-002，纯 JVM 可单测）。
 *
 * 短路规则：
 *  1. 白名单命中：直接返回 CLEAN（理由链中仍保留 allowlist 记录以便审计）。
 *  2. MALICIOUS 命中：立即停止后续 checker，返回 MALICIOUS。
 *  3. 所有 checker 无命中：返回 UNKNOWN（FR-001 明确 UNKNOWN 不得当 CLEAN）。
 *  4. SUSPICIOUS 命中但无 MALICIOUS：继续跑完所有 checker，最终 SUSPICIOUS。
 */
class VerdictPipeline(
    val checkers: List<VerdictChecker>,
) {
    /** 用默认 4 个 checker 构造（allowlist → blacklist → local → cloud-占位）。 */
    constructor(
        allowlist: UserAllowlistChecker = UserAllowlistChecker(),
        blacklist: HashBlacklistChecker = HashBlacklistChecker(),
        localRules: LocalRuleChecker = LocalRuleChecker(),
        cloud: CloudChecker = CloudUnavailableChecker(),
    ) : this(listOf(allowlist, blacklist, localRules, cloud))

    private val sorted = checkers.sortedBy { it.priority }

    /** 对 [subject] 执行完整判定管线，返回 [VerdictReport]。不会抛异常。 */
    fun scan(subject: ScanSubject): VerdictReport {
        val reasons = mutableListOf<VerdictReason>()
        var top: Verdict = Verdict.CLEAN
        var shortCircuited = false

        for (checker in sorted) {
            if (shortCircuited) break
            val hits = runCatching { checker.check(subject) }
                .getOrElse { t ->
                    listOf(VerdictReason(
                        source = "checker-error:${checker.name}",
                        severity = Verdict.UNKNOWN,
                        message = "检查器 ${checker.name} 异常：${t.message ?: t.javaClass.simpleName}",
                        detail = t.javaClass.name,
                    ))
                }

            for (hit in hits) {
                reasons += hit
                when (hit.severity) {
                    Verdict.MALICIOUS -> {
                        top = Verdict.MALICIOUS
                        shortCircuited = true // 黑名单 / 特征库 / MALICIOUS 立即短路
                        break
                    }
                    Verdict.SUSPICIOUS -> if (top.severityWeight < hit.severity.severityWeight) top = Verdict.SUSPICIOUS
                    Verdict.UNKNOWN -> if (top.severityWeight < hit.severity.severityWeight) top = Verdict.UNKNOWN
                    Verdict.CLEAN -> {
                        if (hit.source == "allowlist") {
                            top = Verdict.CLEAN
                            shortCircuited = true
                            break
                        }
                    }
                }
            }
        }

        // FR-001：完全无命中（所有 checker 都返回空）→ UNKNOWN
        if (top == Verdict.CLEAN && reasons.none { it.severity == Verdict.CLEAN }) {
            top = Verdict.UNKNOWN
            reasons += VerdictReason(
                source = "pipeline",
                severity = Verdict.UNKNOWN,
                message = "无匹配规则，判定为未知（未静默放行）",
                detail = "checkers=${sorted.map { it.name }}",
            )
        }

        return VerdictReport(
            verdict = top,
            reasons = reasons.toList(),
            subjectSha256 = subject.sha256,
        )
    }
}

/**
 * 用户白名单检查器（N-VIR-006 FR-004，priority=5，最早执行）。
 * 用户在误报面板一键加入白名单后，对应 sha256 进入本表；命中直接 CLEAN，
 * 理由链中明确标注 "用户已加入白名单"（不做静默放行）。
 */
class UserAllowlistChecker : VerdictChecker {
    override val priority: Int = PRIORITY
    override val name: String = "allowlist"

    private val allowlist = java.util.concurrent.ConcurrentHashMap<String, AllowlistEntry>()

    data class AllowlistEntry(
        val addedAtMs: Long,
        val reason: String,
        val addedByUser: Boolean = true,
    )

    fun add(sha256: String, reason: String = "用户手动加入白名单") {
        val normalized = sha256.lowercase().trim()
        require(normalized.length == 64) { "非法 sha256：$sha256" }
        allowlist[normalized] = AllowlistEntry(System.currentTimeMillis(), reason)
    }

    fun remove(sha256: String) = allowlist.remove(sha256.lowercase().trim())

    fun contains(sha256: String): Boolean = allowlist.containsKey(sha256.lowercase().trim())

    fun entries(): Map<String, AllowlistEntry> = allowlist.toMap()

    fun clear() = allowlist.clear()

    override fun check(subject: ScanSubject): List<VerdictReason> {
        val entry = allowlist[subject.sha256.lowercase()] ?: return emptyList()
        return listOf(
            VerdictReason(
                source = "allowlist",
                severity = Verdict.CLEAN,
                message = "该文件已在用户白名单中（${entry.reason}），跳过拦截",
                detail = "addedAt=${entry.addedAtMs}",
            ),
        )
    }

    companion object {
        const val PRIORITY = 5
    }
}

/**
 * 哈希黑名单检查器（N-VIR-002 FR-003，priority=10）。命中立即返回 MALICIOUS。
 * 支持运行时增量更新（从远端签名拉取后由调用方调用 [addAll]）。
 */
class HashBlacklistChecker : VerdictChecker {
    override val priority: Int = PRIORITY
    override val name: String = "blacklist"

    private val blacklist = java.util.concurrent.ConcurrentHashMap<String, String>()

    fun add(sha256: String, description: String) {
        val normalized = sha256.lowercase().trim()
        require(normalized.length == 64) { "非法 sha256：$sha256" }
        blacklist[normalized] = description
    }

    fun addAll(entries: Map<String, String>) {
        entries.forEach { (k, v) -> add(k, v) }
    }

    fun remove(sha256: String) {
        blacklist.remove(sha256.lowercase().trim())
    }

    fun clear() = blacklist.clear()

    fun size(): Int = blacklist.size

    fun contains(sha256: String): Boolean = blacklist.containsKey(sha256.lowercase().trim())

    override fun check(subject: ScanSubject): List<VerdictReason> {
        val desc = blacklist[subject.sha256.lowercase()] ?: return emptyList()
        return listOf(
            VerdictReason(
                source = "blacklist",
                severity = Verdict.MALICIOUS,
                message = "命中本地恶意软件哈希黑名单：$desc",
                detail = "sha256=${subject.sha256}; desc=$desc",
            ),
        )
    }

    companion object {
        const val PRIORITY = 10
    }
}
