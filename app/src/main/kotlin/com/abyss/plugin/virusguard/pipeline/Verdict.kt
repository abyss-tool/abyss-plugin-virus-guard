package com.abyss.plugin.virusguard.pipeline

/**
 * 宿主管线兼容层（N-VIR-001 ~ N-VIR-006 的实现面，自主仓 `core:common/virus` 迁入）。
 *
 * 与 Gen-20 引擎的关系：**并联裁决，取更严结论**。宿主管线贡献 Gen-20 没有的
 * 三类证据 —— 版本化本地特征库（签名库分片 + 新鲜度 + 差量链）、持久化哈希黑名单
 * 存储、云查毒调度接口；Gen-20 贡献十引擎加权融合。任何一侧判 MALICIOUS，
 * 统一结论就是 MALICIOUS（见 `guard/UnifiedScanner`）。
 *
 * 本文件：判定结论 / 理由 / 报告。
 */

/**
 * 判定结果枚举（N-VIR-002 FR-001）。
 *
 *  - CLEAN：所有启用的检查器均未发现威胁。
 *  - SUSPICIOUS：至少一个 SUSPICIOUS 级规则命中，未命中 MALICIOUS。
 *  - MALICIOUS：命中 MALICIOUS 级规则（哈希黑名单 / 特征库 / 本地高权特征 / 云返回恶意）。
 *  - UNKNOWN：管线无有效信号（如云查询不可达且本地规则无命中），**绝不静默放行**。
 *
 * 短路策略：MALICIOUS 命中后立即停止后续检查。
 *
 * **注意：严重度比较必须用 [severityWeight]，禁止用 ordinal/`<` 比较** ——
 * 枚举实现 Comparable 后，成员 compareTo（按声明序）优先级高于任何扩展运算符。
 */
enum class Verdict(
    /** 严重度权重（升序）：CLEAN=0 < UNKNOWN=1 < SUSPICIOUS=2 < MALICIOUS=3。判定聚合只比这个。 */
    val severityWeight: Int,
) {
    CLEAN(0),
    UNKNOWN(1),
    SUSPICIOUS(2),
    MALICIOUS(3),
}

/**
 * 单条判定理由（N-VIR-002 FR-002）。
 *
 * @property source 判定来源标识（"blacklist"/"local-rule:rule_id"/"signature-db:<name>"/"cloud:virustotal"/"allowlist"/...）
 * @property severity 本条理由的严重度（对应 Verdict 等级）
 * @property message 人话说明（展示给用户、写入审计）
 * @property detail 机器可读细节（规则ID/匹配串/云结果数等），不向用户展示但进入审计日志。
 */
data class VerdictReason(
    val source: String,
    val severity: Verdict,
    val message: String,
    val detail: String = "",
)

/**
 * 判定管线最终报告（N-VIR-002 §4 契约）。
 *
 * @property verdict 最终结论
 * @property reasons 可审计的理由链（按命中顺序排列，MALICIOUS 命中短路后只包含短路点及之前的理由）
 * @property scannedAtMs 判定完成时间戳
 * @property subjectSha256 对应 ScanSubject.sha256，方便审计关联
 */
data class VerdictReport(
    val verdict: Verdict,
    val reasons: List<VerdictReason>,
    val scannedAtMs: Long = System.currentTimeMillis(),
    val subjectSha256: String,
) {
    /** 是否由黑名单命中导致（便利判断，UI 高亮用）。 */
    fun isBlacklistHit(): Boolean = reasons.any { it.source == "blacklist" && it.severity == Verdict.MALICIOUS }

    /** 是否命中本地特征库。 */
    fun isSignatureDbHit(): Boolean = reasons.any { it.source.startsWith("signature-db:") && it.severity == Verdict.MALICIOUS }

    /** 是否命中本地规则（非云、非黑名单）。 */
    fun isLocalRuleHit(): Boolean = reasons.any { it.source.startsWith("local-rule:") }

    /** 是否云查询返回结果。 */
    fun isCloudHit(): Boolean = reasons.any { it.source.startsWith("cloud:") && it.source != "cloud:unavailable" }

    /** 是否有云查询失败记录（UNKNOWN 下用于提示用户"云查询不可用"）。 */
    fun cloudFailed(): Boolean = reasons.any { it.source == "cloud:unavailable" }

    /** 最高严重度原因（用于弹窗标题）。必须比 severityWeight。 */
    fun topReason(): VerdictReason? = reasons.maxByOrNull { it.severity.severityWeight }
}
