package com.abyss.plugin.virusguard.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 处置链测试 —— 把「命令发出去了」和「病毒真没了」分开。
 *
 * 每个用例对应一种真实失败形态：设备管理器挡住卸载、卸载命令成功但包还在、
 * 卸掉立刻装回来、能力没授予。三种都必须被断言成 DEGRADED，绝不能报成功。
 */
class DisposalChainTest {

    private var now = 1_000_000L
    private val audit = mutableListOf<Pair<String, String>>()

    /** 可编排的假执行环境：装了哪些包、哪一步会失败、读回会不会说谎。 */
    private class FakeSink(
        initial: Set<String>,
        private val failFreeze: Boolean = false,
        private val failUninstall: Boolean = false,
        private val failRevokeAdmin: Boolean = false,
        private val failResidualStages: Set<ResidualStage> = emptySet(),
        /** 前 N 次读回谎报「包还在」（模拟卸载命令成功但未生效）。 */
        private val readbackLieUntilCall: Int = 0,
        /** 二次读回是否发现重装回流。 */
        private val reinstallOnSecondReadback: Boolean = false,
    ) : DisposalSink {
        val installed: MutableSet<String> = initial.toMutableSet()
        var uninstallCalls = 0
        var readbackCalls = 0
        var residualCalls = 0

        override fun freeze(packageName: String): SinkResult =
            if (failFreeze) SinkResult(false, "组件禁用被拒") else SinkResult(true, "已禁用 4 个组件")

        override fun uninstall(packageName: String, useUser0: Boolean): SinkResult {
            uninstallCalls += 1
            if (failUninstall) return SinkResult(false, "pm uninstall 返回 Failure [DELETE_FAILED_INTERNAL_ERROR]")
            installed.remove(packageName)
            return SinkResult(true, if (useUser0) "Success (--user 0)" else "Success")
        }

        override fun isInstalled(packageName: String): Boolean {
            readbackCalls += 1
            if (reinstallOnSecondReadback && readbackCalls >= 2) return true
            if (readbackCalls <= readbackLieUntilCall) return true
            return packageName in installed
        }

        override fun residual(packageName: String, stage: ResidualStage): SinkResult {
            residualCalls += 1
            if (stage == ResidualStage.REVOKE_DEVICE_ADMIN && failRevokeAdmin) {
                return SinkResult(false, "DeviceAdmin 仍活跃（卸载会被系统拒绝）")
            }
            if (stage in failResidualStages) return SinkResult(false, "${stage.label}失败")
            return SinkResult(true, "${stage.label}完成")
        }
    }

    private fun chain(sink: DisposalSink) =
        DisposalChain(sink = sink, clock = { now }, onAudit = { e, d -> audit += e to d })

    private val cert = "22".repeat(32)
    private val maliciousReport = Gen20Pipeline().analyze(
        ThreatInput(
            target = "com.bank.update.svc", kind = TargetKind.APK,
            packageName = "com.bank.update.svc", apkSha256 = "11".repeat(32),
            signerCertSha256 = listOf(cert),
            requestedPermissions = listOf("android.permission.SEND_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
            behaviorFlags = setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.ACCESSIBILITY_ABUSE),
        ),
    )
    private val snapshot = DisposalSnapshot(
        apkSnapshotPath = "/vault/com.bank.update.svc/base.apk",
        recoveryCode = "R-9F2A",
        signerCertSha256 = cert,
    )

    private val autoOn = AutoDisposalContext(enabled = true, candidateCount = 1, snapshotAvailable = true)

    private fun decision(action: DisposalAction, automatic: Boolean = true) = PolicyDecision(
        action = action,
        legacy = com.abyss.plugin.virusguard.verdict.VerdictEngine.Verdict.REVIEW,
        reason = "测试裁决",
        automatic = automatic,
    )

    @Test
    fun `白名单硬短路 - 一个动作都不做`() {
        val sink = FakeSink(setOf("com.trusted.app"))
        val outcome = chain(sink).execute(
            maliciousReport.copy(whitelisted = true, verdict = ThreatVerdict.CLEAN),
            decision(DisposalAction.UNINSTALL), autoOn, snapshot, DisposalGrant.FULL,
        )
        assertTrue(outcome is DisposalOutcome.Refused)
        assertEquals(0, sink.uninstallCalls)
        assertEquals(0, sink.residualCalls)
    }

    @Test
    fun `四条件不齐 - 降级为仅冻结，绝不卸载`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val outcome = chain(sink).execute(
            maliciousReport,
            decision(DisposalAction.UNINSTALL),
            // 候选数未知 = 不唯一（fail-closed）
            autoOn.copy(candidateCount = null),
            snapshot,
            DisposalGrant.FULL,
        )
        assertTrue(outcome is DisposalOutcome.Degraded)
        assertEquals("未授权卸载时不得发卸载命令", 0, sink.uninstallCalls)
        assertTrue(
            "L1 冻结应已执行",
            (outcome as DisposalOutcome.Degraded).steps.any { it.phase == DisposalPhase.L1_FREEZE },
        )
    }

    @Test
    fun `撤设备管理器失败 - 不卸载（系统会拒绝，不把拒绝当成功）`() {
        val sink = FakeSink(setOf("com.bank.update.svc"), failRevokeAdmin = true)
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot, DisposalGrant.FULL,
        )
        assertTrue(outcome is DisposalOutcome.Degraded)
        assertEquals("撤不掉 DeviceAdmin 就不得发卸载命令", 0, sink.uninstallCalls)
    }

    @Test
    fun `完整成功 - L2 卸载 + L3 四段清残余 + 读回确认`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot, DisposalGrant.FULL,
        )
        assertTrue("预期 Completed，实际 $outcome", outcome is DisposalOutcome.Completed)
        val steps = (outcome as DisposalOutcome.Completed).steps
        val adminAt = steps.indexOfFirst { it.phase == DisposalPhase.REVOKE_DEVICE_ADMIN }
        val uninstallAt = steps.indexOfFirst { it.phase == DisposalPhase.L2_UNINSTALL }
        assertTrue("撤设备管理器应先于卸载", adminAt in 0 until uninstallAt)
        assertTrue("读回断言必须成功", steps.any { it.phase == DisposalPhase.READBACK && it.ok })
        assertEquals("L3 四段残余清理", 4, steps.count { it.phase == DisposalPhase.RESIDUAL })
        assertTrue("审计应记录完成", audit.any { it.first == "disposal-completed" })
    }

    @Test
    fun `读回仍存在 - 重试 --user 0 后成功`() {
        val sink = FakeSink(setOf("com.bank.update.svc"), readbackLieUntilCall = 1)
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot, DisposalGrant.FULL,
        )
        assertTrue("预期 Completed，实际 $outcome", outcome is DisposalOutcome.Completed)
        assertEquals("应重试 --user 0", 2, sink.uninstallCalls)
    }

    @Test
    fun `读回两次仍存在 - 判降级，绝不报已清除`() {
        val sink = FakeSink(setOf("com.bank.update.svc"), readbackLieUntilCall = 2)
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot, DisposalGrant.FULL,
        )
        assertTrue(outcome is DisposalOutcome.Degraded)
        assertTrue((outcome as DisposalOutcome.Degraded).reason.contains("读回"))
    }

    @Test
    fun `卸载后重装回流 - 判未清除`() {
        val sink = FakeSink(setOf("com.bank.update.svc"), reinstallOnSecondReadback = true)
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot, DisposalGrant.FULL,
        )
        assertTrue(outcome is DisposalOutcome.Degraded)
        assertTrue((outcome as DisposalOutcome.Degraded).reason.contains("回流"))
    }

    @Test
    fun `缺读回断言能力 - 不把命令发出当成功`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val grant = DisposalGrant(
            setOf(
                ActionCapability.FREEZE, ActionCapability.REVOKE_DEVICE_ADMIN,
                ActionCapability.UNINSTALL, ActionCapability.CLEAR_APP_DATA,
                ActionCapability.REVOKE_RUNTIME_GRANTS, ActionCapability.PURGE_RESIDUE_FILES,
                ActionCapability.DROP_TRUST_ENTRIES,
            ),
        )
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot, grant,
        )
        assertTrue("无 READBACK_ASSERT 不得判成功 → $outcome", outcome is DisposalOutcome.Degraded)
        assertEquals(1, sink.uninstallCalls)
    }

    @Test
    fun `缺卸载能力 - 只冻结，不越权`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.UNINSTALL), autoOn, snapshot,
            DisposalGrant(setOf(ActionCapability.FREEZE, ActionCapability.REVOKE_DEVICE_ADMIN)),
        )
        assertTrue(outcome is DisposalOutcome.Degraded)
        assertEquals("无 UNINSTALL 能力不得发卸载命令", 0, sink.uninstallCalls)
    }

    @Test
    fun `隔离裁决 - 只冻结即 Contained（不越界卸载）`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.QUARANTINE),
            AutoDisposalContext.DISABLED, null,
            DisposalGrant(setOf(ActionCapability.FREEZE)),
        )
        assertTrue(outcome is DisposalOutcome.Contained)
        assertEquals("隔离路径不得卸载", 0, sink.uninstallCalls)
    }

    @Test
    fun `隔离裁决但无 FREEZE 能力 - 直接拒绝`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.QUARANTINE),
            AutoDisposalContext.DISABLED, null, DisposalGrant.NONE,
        )
        assertTrue(outcome is DisposalOutcome.Refused)
        assertTrue((outcome as DisposalOutcome.Refused).missingCapabilities.contains(ActionCapability.FREEZE))
    }

    @Test
    fun `默认档策略裁决非 UNINSTALL - 拒绝处置（默认档无自动卸载路径）`() {
        val sink = FakeSink(setOf("com.bank.update.svc"))
        val outcome = chain(sink).execute(
            maliciousReport, decision(DisposalAction.NOTIFY, automatic = false),
            AutoDisposalContext.DISABLED, null, DisposalGrant.FULL,
        )
        assertTrue(outcome is DisposalOutcome.Refused)
        assertEquals(0, sink.uninstallCalls)
    }
}
