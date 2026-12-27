package com.abyss.plugin.virusguard.pipeline

/**
 * 一段特征库差量包（N-VIR-003 FR-001）。契约字段与发布端 `patches.json` 对齐；
 * sha256 为整段差量包的摘要，应用前后都要校验。
 */
data class SignaturePatch(
    val fromVersion: String,
    val toVersion: String,
    val url: String,
    val sha256: String,
    val sizeBytes: Long,
) {
    init {
        require(SemVer.parse(fromVersion) != null) { "fromVersion 非法 SemVer：$fromVersion" }
        require(SemVer.parse(toVersion) != null) { "toVersion 非法 SemVer：$toVersion" }
        require(url.isNotBlank()) { "差量包 url 不得为空" }
        require(SignatureEntry.isValidSha256(sha256)) { "差量包 sha256 非法（须 64 字符小写十六进制）：$sha256" }
        require(sizeBytes > 0L) { "差量包 sizeBytes 必须为正：$sizeBytes" }
    }
}

/** 差量链被拒绝的原因（fail-closed）。 */
enum class PatchRejectReason {
    NO_PATCH,
    VERSION_MISMATCH,
    CHAIN_BROKEN,
    DUPLICATE_SEGMENT,
    NOT_MONOTONIC,
    EXCEEDS_SIZE_LIMIT,
}

/** 差量链规划结果。 */
sealed interface PatchPlan {
    /** 可依次应用：[steps] 从 [fromVersion] 串到 [toVersion]，累计 [totalBytes]。 */
    data class Applicable(
        val fromVersion: String,
        val toVersion: String,
        val steps: List<SignaturePatch>,
        val totalBytes: Long,
    ) : PatchPlan

    /** 拒绝应用，附带原因与人话说明；调用方应回退整包而非静默继续。 */
    data class Rejected(
        val reason: PatchRejectReason,
        val message: String,
    ) : PatchPlan
}

/**
 * 差量链规划器（N-VIR-003 FR-001/FR-003/FR-005，纯 JVM）。
 *
 * 校验点（任一不满足即 fail-closed 拒绝）：
 *  - 有且仅有一个 fromVersion == 当前版本的起点段；
 *  - 从起点贪心串联，每步 toVersion 恰为下一步 fromVersion；
 *  - 版本严格递增（SemVer 比较，非字符串序）；
 *  - 无重复段、无多起点 / 多后继歧义；
 *  - 单段体积 <= maxPatchBytes，累计 <= maxTotalBytes（zip bomb 防线）。
 */
object SignaturePatchPlanner {
    const val MAX_PATCH_BYTES: Long = 32L * 1024 * 1024
    const val MAX_TOTAL_BYTES: Long = 128L * 1024 * 1024

    fun plan(
        currentVersion: String,
        patches: List<SignaturePatch>,
        maxPatchBytes: Long = MAX_PATCH_BYTES,
        maxTotalBytes: Long = MAX_TOTAL_BYTES,
    ): PatchPlan {
        if (SemVer.parse(currentVersion) == null) {
            return PatchPlan.Rejected(PatchRejectReason.VERSION_MISMATCH, "当前特征库版本非法：$currentVersion")
        }
        if (patches.isEmpty()) {
            return PatchPlan.Rejected(PatchRejectReason.NO_PATCH, "通道内暂无可用差量包，请回退整包更新")
        }

        val starts = patches.filter { it.fromVersion == currentVersion }
        when {
            starts.isEmpty() -> return PatchPlan.Rejected(
                PatchRejectReason.VERSION_MISMATCH,
                "无以当前版本 $currentVersion 为起点的差量段（已是最新或链断裂），请回退整包更新",
            )
            starts.size > 1 -> return PatchPlan.Rejected(
                PatchRejectReason.DUPLICATE_SEGMENT,
                "存在多个起点段（from=$currentVersion），差量链歧义",
            )
        }

        var cursor = starts.single()
        val steps = mutableListOf<SignaturePatch>()
        val seen = mutableSetOf<Pair<String, String>>()
        var total = 0L

        while (true) {
            val segKey = cursor.fromVersion to cursor.toVersion
            if (!seen.add(segKey)) {
                return PatchPlan.Rejected(
                    PatchRejectReason.DUPLICATE_SEGMENT,
                    "差量链出现重复段 ${cursor.fromVersion} → ${cursor.toVersion}",
                )
            }

            val from = requireNotNull(SemVer.parse(cursor.fromVersion))
            val to = requireNotNull(SemVer.parse(cursor.toVersion))
            if (to <= from) {
                return PatchPlan.Rejected(
                    PatchRejectReason.NOT_MONOTONIC,
                    "差量段版本未严格递增：${cursor.fromVersion} → ${cursor.toVersion}",
                )
            }

            if (cursor.sizeBytes > maxPatchBytes) {
                return PatchPlan.Rejected(
                    PatchRejectReason.EXCEEDS_SIZE_LIMIT,
                    "差量段体积超上限（${cursor.sizeBytes} > $maxPatchBytes 字节）",
                )
            }
            total += cursor.sizeBytes
            if (total > maxTotalBytes) {
                return PatchPlan.Rejected(
                    PatchRejectReason.EXCEEDS_SIZE_LIMIT,
                    "差量链累计体积超上限（> $maxTotalBytes 字节）",
                )
            }
            steps += cursor

            val next = patches.filter { it.fromVersion == cursor.toVersion }
            when {
                next.isEmpty() -> return PatchPlan.Applicable(
                    fromVersion = currentVersion,
                    toVersion = cursor.toVersion,
                    steps = steps.toList(),
                    totalBytes = total,
                )
                next.size > 1 -> return PatchPlan.Rejected(
                    PatchRejectReason.DUPLICATE_SEGMENT,
                    "分段 ${cursor.toVersion} 存在多个后继，差量链歧义",
                )
                else -> cursor = next.single()
            }
        }
    }
}
