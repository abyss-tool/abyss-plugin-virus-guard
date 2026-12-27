package com.abyss.plugin.virusguard.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [GuardCommands] 的纯 Kotlin 单测：包名白名单（注入防护）与输出解析的
 * fail-closed 语义。与 appmgr / core:shell 的指令单测同构。
 */
class GuardCommandsTest {

    @Test
    fun forceStop_validPackage() {
        assertEquals("am force-stop com.evil.app", GuardCommands.forceStop("com.evil.app"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun forceStop_rejectsInjection() {
        // 含 shell 元字符的「包名」必须就地拒绝（fail-closed）。
        GuardCommands.forceStop("com.evil; rm -rf /")
    }

    @Test(expected = IllegalArgumentException::class)
    fun uninstall_rejectsSingleSegment() {
        GuardCommands.uninstall("evil")
    }

    @Test
    fun uninstallForUser_clampsUserRange() {
        assertEquals(
            "pm uninstall --user 0 com.evil.app",
            GuardCommands.uninstallForUser("com.evil.app", -5),
        )
        assertEquals(
            "pm uninstall --user 999 com.evil.app",
            GuardCommands.uninstallForUser("com.evil.app", 5000),
        )
    }

    @Test
    fun purgeSequence_containsEveryStep() {
        val cmd = GuardCommands.purgeSequence("com.evil.app")
        assertTrue(cmd.contains("am force-stop com.evil.app"))
        assertTrue(cmd.contains("pm disable-user --user 0 com.evil.app"))
        assertTrue(cmd.contains("pm uninstall com.evil.app"))
        assertTrue(cmd.contains("pm clear com.evil.app"))
    }

    @Test
    fun parsePackageList_skipsGarbage() {
        val output = buildString {
            append("package:com.a.b\n")
            append("Some junk header\n")
            append("package:com.c.d\n")
            append("package:\n")
            append("package:com.evil;rm\n")
        }
        assertEquals(setOf("com.a.b", "com.c.d"), GuardCommands.parsePackageList(output))
    }

    @Test
    fun isValidPackageName_rules() {
        assertTrue(GuardCommands.isValidPackageName("com.a.b"))
        assertFalse(GuardCommands.isValidPackageName("com"))
        assertFalse(GuardCommands.isValidPackageName("com.a;b"))
        assertFalse(GuardCommands.isValidPackageName("com.a b"))
    }
}
