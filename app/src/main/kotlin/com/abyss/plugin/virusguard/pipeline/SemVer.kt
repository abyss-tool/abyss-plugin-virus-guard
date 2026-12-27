package com.abyss.plugin.virusguard.pipeline

/**
 * SemVer 2.0.0 语义化版本（宿主 `core:common/SemVer` 的镜像副本，纪律不变）。
 *
 * 在本插件的用途：
 *  - 本地特征库版本（[SignatureDatabase]）与差量链 from → to 的比较；
 *  - 规则包 version 校验。
 *
 * 约束：主/次/修订必须为非负整数；预发布与构建元数据段遵循 SemVer 规范。
 * 解析失败返回 null —— 调用方负责 fail-closed（坏版本号一律视为「不可用」）。
 */
data class SemVer(
    val major: Int,
    val minor: Int,
    val patch: Int,
    val preRelease: String? = null,
    val build: String? = null,
) : Comparable<SemVer> {

    override fun compareTo(other: SemVer): Int {
        if (major != other.major) return major.compareTo(other.major)
        if (minor != other.minor) return minor.compareTo(other.minor)
        if (patch != other.patch) return patch.compareTo(other.patch)
        val mine = preRelease
        val theirs = other.preRelease
        return when {
            mine == null && theirs == null -> 0
            mine == null -> 1
            theirs == null -> -1
            else -> comparePreRelease(mine, theirs)
        }
    }

    /** 预发布段比较：`.` 分隔标识符，数值段按数值、字母段按 ASCII。 */
    private fun comparePreRelease(a: String, b: String): Int {
        val left = a.split('.')
        val right = b.split('.')
        val n = minOf(left.size, right.size)
        for (i in 0 until n) {
            val x = left[i]
            val y = right[i]
            val xNum = x.toBigIntegerOrNull()
            val yNum = y.toBigIntegerOrNull()
            val result = when {
                xNum != null && yNum != null -> xNum.compareTo(yNum)
                xNum != null -> -1 // 数值段优先级恒低于字母段
                yNum != null -> 1
                else -> x.compareTo(y)
            }
            if (result != 0) return result
        }
        return left.size.compareTo(right.size)
    }

    override fun toString(): String = buildString {
        append(major).append('.').append(minor).append('.').append(patch)
        preRelease?.let { append('-').append(it) }
        build?.let { append('+').append(it) }
    }

    companion object {
        private val PATTERN = Regex(
            """^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$""",
        )

        /** 解析 `1.2.3` / `1.2.3-beta.1+001`；非法输入（含超出 Int 范围的数值段）返回 null。 */
        fun parse(raw: String): SemVer? {
            val m = PATTERN.matchEntire(raw.trim()) ?: return null
            val major = m.groupValues[1].toIntOrNull() ?: return null
            val minor = m.groupValues[2].toIntOrNull() ?: return null
            val patch = m.groupValues[3].toIntOrNull() ?: return null
            return SemVer(
                major = major,
                minor = minor,
                patch = patch,
                preRelease = m.groupValues[4].ifEmpty { null },
                build = m.groupValues[5].ifEmpty { null },
            )
        }
    }
}
