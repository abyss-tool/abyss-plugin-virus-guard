package com.abyss.plugin.virusguard.pipeline

/** 黑名单导入模式（N-VIR-003 FR-005）。 */
enum class BlacklistImportMode {
    /** 严格：任何一行非法即抛异常，整批拒绝（fail-closed，默认）。 */
    STRICT,

    /** 宽松：跳过非法行并记录，导入合法行（用于人工整理的用户名单）。 */
    LENIENT,
}

/** 导入结果：[imported] 成功导入的行数；[skipped] 宽松模式下被跳过的原始行（严格模式恒为空）。 */
data class BlacklistImportResult(
    val imported: Int,
    val skipped: List<String>,
)

/**
 * 哈希黑名单独立存储（N-VIR-003 FR-005，纯 JVM）。
 *
 * 与 [HashBlacklistChecker]（内存只读匹配）分工：本类负责**持有 + 编辑 + 导入导出**，
 * 内置条目与用户自定义条目分离，用户条目优先；导出为稳定排序的文本，便于备份。
 *
 * 文本格式（每行一条，`#` 开头为注释，空行忽略）：`sha256,描述`
 */
class HashBlacklistStore {
    private val builtin = LinkedHashMap<String, String>()
    private val user = LinkedHashMap<String, String>()

    fun addBuiltin(sha256: String, description: String) {
        builtin[normalizeOrThrow(sha256)] = description.trim()
    }

    /** 加入用户自定义条目；同键覆盖内置。非法 sha256 抛异常。 */
    fun addUser(sha256: String, description: String) {
        user[normalizeOrThrow(sha256)] = description.trim()
    }

    /** 删除用户自定义条目（内置条目不可在此删除）。 */
    fun removeUser(sha256: String): Boolean = user.remove(sha256.lowercase().trim()) != null

    fun contains(sha256: String): Boolean = lookup(sha256) != null

    /** 查询描述；用户条目优先于内置条目。非法 / 未命中返回 null。 */
    fun lookup(sha256: String): String? {
        val key = sha256.lowercase().trim()
        return user[key] ?: builtin[key]
    }

    fun userCount(): Int = user.size

    fun builtinCount(): Int = builtin.size

    /** 内置 + 用户的合并视图（用户覆盖内置），键已规范化。 */
    @Synchronized
    fun entries(): Map<String, String> {
        val merged = LinkedHashMap<String, String>()
        merged.putAll(builtin)
        merged.putAll(user)
        return merged
    }

    /** 导出为文本：按 sha256 升序，稳定可复现（同数据两次导出逐字节相同）。 */
    fun exportToText(): String =
        entries().entries
            .sortedBy { it.key }
            .joinToString(separator = "\n") { "${it.key},${it.value}" }

    /**
     * 从文本导入用户条目（N-VIR-003 FR-005）。
     * STRICT：任一行非法即抛 [IllegalArgumentException]，不产生部分导入。
     * LENIENT：跳过非法行并在 [BlacklistImportResult.skipped] 中返回原始行。
     */
    @Synchronized
    fun importFrom(
        text: String,
        mode: BlacklistImportMode = BlacklistImportMode.STRICT,
    ): BlacklistImportResult {
        val parsed = mutableListOf<Pair<String, String>>()
        val skipped = mutableListOf<String>()

        text.lineSequence().forEachIndexed { index, raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            val parts = line.split(',', limit = 2)
            val sha = parts.getOrNull(0)?.trim()?.lowercase().orEmpty()
            val desc = parts.getOrNull(1)?.trim().orEmpty()
            if (!SignatureEntry.isValidSha256(sha)) {
                if (mode == BlacklistImportMode.STRICT) {
                    throw IllegalArgumentException("第 ${index + 1} 行 sha256 非法：${parts.getOrNull(0)?.trim()}")
                }
                skipped += line
                return@forEachIndexed
            }
            parsed += sha to desc
        }

        parsed.forEach { (key, desc) -> user[key] = desc }
        return BlacklistImportResult(imported = parsed.size, skipped = skipped.toList())
    }

    /** 把合并视图装载进 [HashBlacklistChecker]，供判定管线使用。 */
    fun loadInto(checker: HashBlacklistChecker) {
        checker.addAll(entries())
    }

    private fun normalizeOrThrow(sha256: String): String {
        val key = sha256.lowercase().trim()
        require(SignatureEntry.isValidSha256(key)) { "非法 sha256（须 64 字符小写十六进制）：$sha256" }
        return key
    }
}

/**
 * 本地启发式特征规则（N-VIR-002，priority=20）。
 *
 * 纯 JVM：基于包名模式 / 签名指纹 / 大小 / 权限组合等静态信号给出判定。
 * 规则集通过 [addRule] 动态注册（支持规则热更新），内置一组常见高风险特征。
 */
class LocalRuleChecker : VerdictChecker {
    override val priority: Int = PRIORITY
    override val name: String = "local-rules"

    /** 一条本地规则：id + 人话语义 + 严重度 + 判定函数。 */
    data class Rule(
        val id: String,
        val label: String,
        val severity: Verdict,
        val match: (ScanSubject) -> Boolean,
    )

    private val rules = java.util.concurrent.CopyOnWriteArrayList<Rule>()

    init {
        addRule(Rule(
            id = "pkg-empty",
            label = "包名为空或非标准 APK 结构，可能为伪装安装包",
            severity = Verdict.SUSPICIOUS,
        ) { it.packageName.isBlank() && it.apkPath.endsWith(".apk", ignoreCase = true) })

        addRule(Rule(
            id = "apk-unsigned",
            label = "APK 无有效签名（可能为篡改重打包）",
            severity = Verdict.SUSPICIOUS,
        ) { it.signerSha256.isBlank() && it.apkPath.endsWith(".apk", ignoreCase = true) })

        addRule(Rule(
            id = "apk-over-200mb-unnamed",
            label = "200MB 以上无包名 APK，异常特征组合",
            severity = Verdict.SUSPICIOUS,
        ) { it.fileSizeBytes > 200L * 1024 * 1024 && it.packageName.isBlank() })

        // 权限组合启发式（v0.11.22）：锁机类恶意软件最典型的三件套 ——
        // 无障碍 + 悬浮窗 + 设备管理器。三者同时出现按 MALICIOUS 处理，命中即短路。
        addRule(Rule(
            id = "perm-lockscreen-combo",
            label = "同时申请无障碍、悬浮窗与设备管理器（锁机典型组合）",
            severity = Verdict.MALICIOUS,
        ) { subject ->
            val p = subject.requestedPermissions
            PERM_ACCESSIBILITY in p && PERM_OVERLAY in p && PERM_DEVICE_ADMIN in p
        })

        addRule(Rule(
            id = "perm-overlay-install",
            label = "悬浮窗叠加静默安装（可覆盖安装更多应用）",
            severity = Verdict.SUSPICIOUS,
        ) { subject ->
            val p = subject.requestedPermissions
            PERM_OVERLAY in p && PERM_INSTALL_PACKAGES in p
        })
    }

    fun addRule(rule: Rule) {
        rules.add(rule)
    }

    fun clearRules() = rules.clear()

    fun ruleCount(): Int = rules.size

    override fun check(subject: ScanSubject): List<VerdictReason> {
        val hits = mutableListOf<VerdictReason>()
        for (rule in rules) {
            val matched = runCatching { rule.match(subject) }.getOrDefault(false)
            if (matched) {
                hits += VerdictReason(
                    source = "local-rule:${rule.id}",
                    severity = rule.severity,
                    message = rule.label,
                    detail = "rule=${rule.id}",
                )
                if (rule.severity == Verdict.MALICIOUS) break
            }
        }
        return hits
    }

    companion object {
        const val PRIORITY = 20

        private const val PERM_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        private const val PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
        private const val PERM_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
        private const val PERM_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    }
}
