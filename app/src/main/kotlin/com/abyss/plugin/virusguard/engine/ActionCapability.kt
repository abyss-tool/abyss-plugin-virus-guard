package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.Serializable

/**
 * 动作能力作用域（ActionCapability）—— 授权粒度是「能力」而不是「命令」。
 *
 * 为什么不用命令白名单：命令可以换写法绕过（`pm uninstall` / `pm uninstall
 * --user 0` / `cmd package uninstall` 是同一件事的三种写法），而能力是语义级的
 * —— 「能不能卸载这个包」只有一个答案。执行器只按能力授权，编排层拿不到的
 * 能力就一定执行不了，换写法混不过去（反劫持的根）。
 *
 * 六类能力与处置链的对应：
 *  - [FREEZE]                → L1 冻结 / 隔离
 *  - [REVOKE_DEVICE_ADMIN]   → L2 之前撤设备管理器（否则卸载会被系统拒绝）
 *  - [UNINSTALL]             → L2 卸载
 *  - [READBACK_ASSERT]       → 卸载后读回断言（「命令发出」≠「真的没了」）
 *  - [CLEAR_APP_DATA] / [REVOKE_RUNTIME_GRANTS] / [PURGE_RESIDUE_FILES] / [DROP_TRUST_ENTRIES]
 *                            → L3 五段清残余
 */
@Serializable
enum class ActionCapability {
    FREEZE,
    REVOKE_DEVICE_ADMIN,
    UNINSTALL,
    READBACK_ASSERT,
    CLEAR_APP_DATA,
    REVOKE_RUNTIME_GRANTS,
    PURGE_RESIDUE_FILES,
    DROP_TRUST_ENTRIES,
}

/** 能力授予集合（fail-closed：空集 = 什么都不能做）。 */
@Serializable
data class DisposalGrant(
    val capabilities: Set<ActionCapability> = emptySet(),
) {
    operator fun contains(capability: ActionCapability): Boolean = capability in capabilities

    /** 缺失能力清单（人话错误出口，不抛异常）。 */
    fun missing(wanted: Set<ActionCapability>): List<ActionCapability> = (wanted - capabilities).toList()

    companion object {
        val NONE = DisposalGrant()

        /** 全能力（仅用于「用户显式开启自动处置档 + 已授权」的执行侧；不可默认授予）。 */
        val FULL = DisposalGrant(ActionCapability.values().toSet())
    }
}

/** L3 五段清残余的阶段定义（顺序即执行顺序；每段可独立授权）。 */
@Serializable
enum class ResidualStage(val label: String, val capability: ActionCapability) {
    REVOKE_DEVICE_ADMIN("撤销设备管理器", ActionCapability.REVOKE_DEVICE_ADMIN),
    DISABLE_COMPONENTS("禁用组件", ActionCapability.FREEZE),
    CLEAR_APP_DATA("清除应用数据", ActionCapability.CLEAR_APP_DATA),
    REVOKE_RUNTIME_GRANTS("回收运行时授权", ActionCapability.REVOKE_RUNTIME_GRANTS),
    PURGE_RESIDUE_FILES("清除残余文件", ActionCapability.PURGE_RESIDUE_FILES),
    DROP_TRUST_ENTRIES("撤销信任条目", ActionCapability.DROP_TRUST_ENTRIES),
}
