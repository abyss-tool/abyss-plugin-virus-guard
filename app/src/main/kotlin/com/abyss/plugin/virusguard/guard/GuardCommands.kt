package com.abyss.plugin.virusguard.guard

/**
 * 系统级处置指令编排（纯 Kotlin，零 Android 依赖 —— 可单测）。自主仓 `feature:guard` 迁入。
 *
 * 工程纪律：UI 层只挑命令 + 解析输出，禁止散落字符串拼接；fail-closed：非法输入就地拒绝。
 *
 * 包名注入防护：包名是**结构化标识符**（Android 强约束字符集），走白名单校验 —— 仅允许
 * 字母 / 数字 / 下划线 / 点，且至少一个点；该字符集不含任何 shell 元字符。
 *
 * 处置链语义（[purgeSequence]）：force-stop → 停用 → 卸载（双域兜底）→ 清数据，逐条以
 * ` ; ` 串联 —— 锁机现场不追求唯一步骤成功，追求「尽可能清干净」。
 */
object GuardCommands {

    private val PACKAGE_NAME = Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+")
    private const val PACKAGE_LINE_PREFIX = "package:"

    fun isValidPackageName(pkg: String): Boolean = pkg.matches(PACKAGE_NAME)

    private fun requirePackage(pkg: String): String {
        require(isValidPackageName(pkg)) {
            "非法包名，已拒绝执行：$pkg（包名只允许字母/数字/下划线与点）"
        }
        return pkg
    }

    /** 强制停止：杀进程 + 停后台服务 + 清空任务栈（锁死病毒第一步）。 */
    fun forceStop(pkg: String): String = "am force-stop ${requirePackage(pkg)}"

    /** 卸载（当前用户域）。 */
    fun uninstall(pkg: String): String = "pm uninstall ${requirePackage(pkg)}"

    /** 卸载指定用户域（0 = 机主）。userId 收敛到 0..999。 */
    fun uninstallForUser(pkg: String, userId: Int): String =
        "pm uninstall --user " + userId.coerceIn(0, 999) + " ${requirePackage(pkg)}"

    /** 清空应用数据（残余配置 / 授权域零残留）。 */
    fun clearData(pkg: String): String = "pm clear ${requirePackage(pkg)}"

    /** 停用（防病毒自启复活）。 */
    fun disable(pkg: String): String = "pm disable-user --user 0 ${requirePackage(pkg)}"

    /** 重新启用（误处置可回滚）。 */
    fun enable(pkg: String): String = "pm enable ${requirePackage(pkg)}"

    /** 列出第三方应用（-3：只列用户自装，系统包天然排除）。 */
    fun listThirdParty(): String = "pm list packages -3"

    /** 列出全部已安装（含停用，-u）。 */
    fun listAll(): String = "pm list packages -u"

    /**
     * 一键处置链（拦截窗「卸载并清理」按钮的落地指令）：
     * 强制停止 → 停用 → 卸载（当前域）→ 卸载（机主域兜底）→ 清数据。逐条 ` ; ` 串联。
     */
    fun purgeSequence(pkg: String): String {
        val p = requirePackage(pkg)
        return buildString {
            append("am force-stop ").append(p).append(" ; ")
            append("pm disable-user --user 0 ").append(p).append(" ; ")
            append("pm uninstall ").append(p).append(" ; ")
            append("pm uninstall --user 0 ").append(p).append(" ; ")
            append("pm clear ").append(p)
        }
    }

    /**
     * `pm list packages` 系列输出的统一解析：容忍首尾空白 / \r\n / 重复行；
     * 每个候选包名都过白名单 —— 输出里混入的任何杂质行都不会进入集合。
     */
    fun parsePackageList(output: String): Set<String> = buildSet {
        output.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (!line.startsWith(PACKAGE_LINE_PREFIX)) return@forEach
            val pkg = line.removePrefix(PACKAGE_LINE_PREFIX).trim()
            if (isValidPackageName(pkg)) add(pkg)
        }
    }
}
