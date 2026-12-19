package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

/**
 * 处置阶段（可审计的最小单元）—— 每一步都带阶段标签，绝不把「卸载命令已发出」
 * 记成「已卸载」。
 */
@Serializable
enum class DisposalPhase(val label: String) {
    L1_FREEZE("L1 冻结"),
    REVOKE_DEVICE_ADMIN("L2 前置 · 撤销设备管理器"),
    L2_UNINSTALL("L2 卸载"),
    READBACK("读回断言"),
    RESIDUAL("L3 清残余"),
}

/** 处置链上的一步（阶段 / 残余段 / 时刻 / 成败 / 人话说明）。 */
data class DisposalStep(
    val phase: DisposalPhase,
    val residualStage: ResidualStage? = null,
    val at: Long,
    val ok: Boolean,
    val detail: String,
)

/**
 * 处置链（DisposalChain）—— L1 冻结 → L2 卸载 → L3 清残余的可执行编排内核。
 *
 * 这条链存在的唯一理由：**「命令发出去了」不等于「病毒没了」**。真实对抗里
 * 失败有三种形态 —— 卸载被设备管理器挡住、卸载命令返回成功但包还在、卸掉之后
 * 立刻重装回来。三种都必须被断言出来，否则面板上就是一句谎话。
 *
 * 硬闸门（任一不满足即降级，绝不猜）：
 *  1. **白名单硬短路**：`report.whitelisted` 为真直接拒绝 —— 白名单应用在任何
 *     档位下都不进处置链（N-WL-001）；
 *  2. **四条件**（仅 L2 路径）：显式自动处置档开启 + 决定性证据 + 候选唯一 +
 *     卸载快照与恢复码已备（[AutoDisposalContext] / [DisposalSnapshot]）；
 *  3. **撤设备管理器前置**：L2 之前必须先撤 DeviceAdmin —— 撤不掉就不卸，
 *     降级为「仅冻结」，不把系统拒绝当成成功；
 *  4. **读回断言**：`pm list packages` 里包真的没了才算 L2 成功；仍在则带
 *     `--user 0` 重试一次，仍失败即判 DEGRADED；
 *  5. **反重装回流断言**：卸载确认后二次读回 —— 包又回来了即判回流，
 *     绝不报「已清除」。
 *
 * 能力纪律：每一步都要求对应的 [ActionCapability]；执行侧没授予的能力，
 * 该步直接判为不可执行并计入降级原因（fail-closed，不静默跳过）。
 *
 * 纯 JVM：全部判定在本类，设备动作经 [DisposalSink] 注入，JVM 单测用假 sink
 * 跑全部分支（成功 / 降级 / 拒绝 / 回流）。
 */
class DisposalChain(
    private val sink: DisposalSink,
    private val clock: () -> Long = System::currentTimeMillis,
    private val onAudit: (event: String, detail: String) -> Unit = { _, _ -> },
) {

    /**
     * 执行处置。
     *
     * @param report 判定报告（白名单 / 决定性证据的来源）
     * @param decision 策略裁决（只有 UNINSTALL / QUARANTINE 会进链，其余拒绝）
     * @param auto 自动处置档上下文（四条件）
     * @param snapshot 卸载快照（L2 必需；null = 未备快照）
     * @param grant 执行侧授予的能力集合
     */
    fun execute(
        report: VerdictReport,
        decision: PolicyDecision,
        auto: AutoDisposalContext = AutoDisposalContext.DISABLED,
        snapshot: DisposalSnapshot? = null,
        grant: DisposalGrant = DisposalGrant.NONE,
    ): DisposalOutcome {
        // 闸门 1：白名单硬短路 —— 高于一切档位与证据
        if (report.whitelisted) {
            return refuse("白名单硬短路：白名单应用不进入处置链（N-WL-001）", emptySet(), grant)
        }
        val target = report.target
        if (target.isBlank()) {
            return refuse("处置目标为空（fail-closed：不猜测目标）", emptySet(), grant)
        }

        val steps = mutableListOf<DisposalStep>()

        // ── L1 路径（隔离冻结）：策略只授权到 QUARANTINE ───────────────────
        if (decision.action == DisposalAction.QUARANTINE) {
            if (ActionCapability.FREEZE !in grant) {
                return refuse("隔离冻结需要 FREEZE 能力，执行侧未授予", setOf(ActionCapability.FREEZE), grant)
            }
            val frozen = sink.freeze(target)
            steps += step(DisposalPhase.L1_FREEZE, ResidualStage.DISABLE_COMPONENTS, frozen)
            return if (frozen.ok) {
                onAudit("disposal-contained", "$target → L1 冻结（可恢复）")
                DisposalOutcome.Contained(target, steps)
            } else {
                DisposalOutcome.Degraded(target, "L1 冻结失败：${frozen.detail}", steps)
            }
        }

        // ── L2/L3 路径：只有 UNINSTALL 裁决才走 ────────────────────────────
        if (decision.action != DisposalAction.UNINSTALL) {
            return refuse("策略未授权处置（裁决 = ${decision.action}）：${decision.reason}", emptySet(), grant)
        }

        // 闸门 2：四条件（缺一项就只冻结，不卸）
        val missing = missingAutoConditions(report, auto, snapshot)
        if (missing.isNotEmpty()) {
            val reason = "自动卸载条件不齐备（缺 ${missing.joinToString("、")}）—— 降级为仅冻结"
            val frozen = if (ActionCapability.FREEZE in grant) sink.freeze(target) else null
            if (frozen != null) steps += step(DisposalPhase.L1_FREEZE, ResidualStage.DISABLE_COMPONENTS, frozen)
            return if (frozen?.ok == true) {
                DisposalOutcome.Degraded(target, reason, steps)
            } else {
                refuse("$reason；且无 FREEZE 能力，未执行任何动作", setOf(ActionCapability.FREEZE), grant)
            }
        }

        // 闸门 3：撤设备管理器必须先于卸载（撤不掉 = 系统会拒绝卸载）
        val adminRevoked: Boolean
        if (ActionCapability.REVOKE_DEVICE_ADMIN in grant) {
            val revoked = sink.residual(target, ResidualStage.REVOKE_DEVICE_ADMIN)
            steps += step(DisposalPhase.REVOKE_DEVICE_ADMIN, ResidualStage.REVOKE_DEVICE_ADMIN, revoked)
            adminRevoked = revoked.ok
            if (!adminRevoked) {
                val frozen = if (ActionCapability.FREEZE in grant) sink.freeze(target) else null
                if (frozen != null) steps += step(DisposalPhase.L1_FREEZE, ResidualStage.DISABLE_COMPONENTS, frozen)
                return DisposalOutcome.Degraded(
                    target,
                    "撤设备管理器失败（${revoked.detail}）—— 卸载会被系统拒绝，已降级为${if (frozen?.ok == true) "冻结" else "无动作"}",
                    steps,
                )
            }
        } else {
            // 没有撤 DeviceAdmin 的能力 = 不能安全卸载（可能被系统拒），只冻结
            val frozen = if (ActionCapability.FREEZE in grant) sink.freeze(target) else null
            if (frozen != null) steps += step(DisposalPhase.L1_FREEZE, ResidualStage.DISABLE_COMPONENTS, frozen)
            return DisposalOutcome.Degraded(
                target,
                "缺 REVOKE_DEVICE_ADMIN 能力 —— 无法保证卸载不被设备管理器拦截，已降级为${if (frozen?.ok == true) "冻结" else "无动作"}",
                steps,
            )
        }

        // ── L1：先冻结再卸（卸载失败时至少已失去运行能力）────────────────
        if (ActionCapability.FREEZE in grant) {
            val frozen = sink.freeze(target)
            steps += step(DisposalPhase.L1_FREEZE, ResidualStage.DISABLE_COMPONENTS, frozen)
            if (!frozen.ok) onAudit("disposal-freeze-failed", "$target → ${frozen.detail}")
        }

        // ── L2：卸载 ──────────────────────────────────────────────────────
        if (ActionCapability.UNINSTALL !in grant) {
            return DisposalOutcome.Degraded(target, "缺 UNINSTALL 能力 —— 已冻结但未卸载", steps)
        }
        val uninstalled = sink.uninstall(target, useUser0 = false)
        steps += step(DisposalPhase.L2_UNINSTALL, null, uninstalled.copy(detail = "pm uninstall → ${uninstalled.detail}"))
        if (!uninstalled.ok) {
            return DisposalOutcome.Degraded(target, "卸载命令失败：${uninstalled.detail}", steps)
        }

        // 闸门 4：读回断言 —— 命令成功 ≠ 包没了
        if (ActionCapability.READBACK_ASSERT !in grant) {
            return DisposalOutcome.Degraded(target, "缺 READBACK_ASSERT 能力 —— 无法确认包已移除（不把命令发出当成功）", steps)
        }
        if (sink.isInstalled(target)) {
            val retry = sink.uninstall(target, useUser0 = true)
            steps += step(DisposalPhase.L2_UNINSTALL, null, retry.copy(detail = "重试 --user 0 → ${retry.detail}"))
            if (retry.ok && !sink.isInstalled(target)) {
                steps += readbackStep(ok = true, detail = "二次卸载（--user 0）后读回确认已移除")
            } else {
                steps += readbackStep(ok = false, detail = "读回仍存在：卸载未生效（可能被设备管理器 / 工作策略拦截）")
                steps += purgeResidue(target, grant)
                return DisposalOutcome.Degraded(target, "卸载未生效（读回仍存在）—— 已执行残余清理，但包仍在", steps)
            }
        } else {
            steps += readbackStep(ok = true, detail = "读回确认已移除")
        }

        // 闸门 5：反重装回流断言（卸掉立刻装回来是最常见的对抗手法）
        if (sink.isInstalled(target)) {
            steps += readbackStep(ok = false, detail = "二次读回发现包回流（疑似重装）")
            return DisposalOutcome.Degraded(target, "卸载后检测到重装回流 —— 判定为未清除", steps)
        }

        // ── L3：五段清残余 ────────────────────────────────────────────────
        steps += purgeResidue(target, grant)

        val residueFailed = steps.filter { it.phase == DisposalPhase.RESIDUAL && !it.ok }
        return if (residueFailed.isEmpty()) {
            onAudit("disposal-completed", "$target → L2 卸载 + L3 清残余全部完成（读回确认）")
            DisposalOutcome.Completed(target, steps)
        } else {
            onAudit("disposal-residue-partial", "$target → 残余清理 ${residueFailed.size} 段失败")
            DisposalOutcome.Degraded(
                target,
                "包已移除，但残余清理 ${residueFailed.size} 段失败（${residueFailed.joinToString { it.residualStage?.label.orEmpty() }}）",
                steps,
            )
        }
    }

    /** L3 四段清残余（按 [ResidualStage] 顺序；未授权的段计入失败，不静默跳过）。 */
    private fun purgeResidue(target: String, grant: DisposalGrant): List<DisposalStep> =
        RESIDUAL_STAGES.map { stage ->
            if (stage.capability !in grant) {
                step(DisposalPhase.RESIDUAL, stage, SinkResult(false, "未授予 ${stage.capability} 能力（fail-closed：不静默跳过）"))
            } else {
                step(DisposalPhase.RESIDUAL, stage, sink.residual(target, stage))
            }
        }

    private fun missingAutoConditions(
        report: VerdictReport,
        auto: AutoDisposalContext,
        snapshot: DisposalSnapshot?,
    ): List<String> = buildList {
        if (!auto.enabled) add("显式自动处置档未开启")
        if (!report.hasDecisiveEvidence) add("决定性证据")
        if (!auto.candidateUnique) add("候选唯一")
        if (snapshot == null) add("卸载快照与恢复码")
    }

    private fun step(phase: DisposalPhase, residual: ResidualStage?, result: SinkResult) =
        DisposalStep(phase = phase, residualStage = residual, at = clock(), ok = result.ok, detail = result.detail)

    private fun readbackStep(ok: Boolean, detail: String) =
        DisposalStep(phase = DisposalPhase.READBACK, residualStage = null, at = clock(), ok = ok, detail = detail)

    private fun refuse(reason: String, missing: Set<ActionCapability>, grant: DisposalGrant) =
        DisposalOutcome.Refused(reason = reason, missingCapabilities = grant.missing(missing))

    companion object {
        /** L3 四段（撤设备管理器是 L2 的前置闸门，不算残余清理段）。 */
        private val RESIDUAL_STAGES = listOf(
            ResidualStage.CLEAR_APP_DATA,
            ResidualStage.REVOKE_RUNTIME_GRANTS,
            ResidualStage.PURGE_RESIDUE_FILES,
            ResidualStage.DROP_TRUST_ENTRIES,
        )
    }
}

/** 设备动作出口（Android 侧由 Shizuku 执行层实现；JVM 单测用假 sink）。 */
interface DisposalSink {
    /** L1 冻结 / 隔离（禁用组件或挂起）。 */
    fun freeze(packageName: String): SinkResult

    /** L2 卸载。`useUser0 = true` 表示带 `--user 0`（多用户 / 工作资料场景）。 */
    fun uninstall(packageName: String, useUser0: Boolean): SinkResult

    /** 读回断言：`pm list packages` 里该包是否仍存在。 */
    fun isInstalled(packageName: String): Boolean

    /** L2 前置与 L3 残余清理。 */
    fun residual(packageName: String, stage: ResidualStage): SinkResult
}

/** 单个设备动作的结果（人话 detail，绝不裸抛异常穿透编排层）。 */
data class SinkResult(val ok: Boolean, val detail: String)

/**
 * 卸载快照（四条件之一）—— 卸载前必须备好的可撤回凭据。
 * 与 `ShieldRepository.UninstallSnapshot` 同构：本类型属判定内核侧契约，
 * 持久化侧按同名字段落库。
 */
data class DisposalSnapshot(
    val apkSnapshotPath: String,
    val recoveryCode: String,
    val signerCertSha256: String? = null,
)

/** 处置结果（四种，绝不混淆「做到了」和「没做到」）。 */
sealed class DisposalOutcome {
    /** 目标已达成：L2 卸载 + L3 清残余全部完成，且读回确认。 */
    data class Completed(val target: String, val steps: List<DisposalStep>) : DisposalOutcome()

    /** 仅达成遏制（L1 冻结成功，未卸载）—— 隔离路径的正常终态。 */
    data class Contained(val target: String, val steps: List<DisposalStep>) : DisposalOutcome()

    /** 降级：做了部分动作但目标未达成（原因必须人话可读）。 */
    data class Degraded(val target: String, val reason: String, val steps: List<DisposalStep>) : DisposalOutcome()

    /** 拒绝：一个动作都没做（白名单 / 无授权 / 目标非法）。 */
    data class Refused(val reason: String, val missingCapabilities: List<ActionCapability>) : DisposalOutcome()
}
