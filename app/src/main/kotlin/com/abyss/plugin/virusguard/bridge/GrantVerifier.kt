package com.abyss.plugin.virusguard.bridge

import com.abyss.plugin.virusguard.PluginContract
import kotlinx.serialization.Serializable
import java.util.concurrent.ConcurrentHashMap

/**
 * 宿主签发的会话凭证（ARC-102 §4 五元组的镜像 DTO —— 字段名与主仓
 * `SessionGrant` 一一对应；宿主侧 kotlinx/AIDL 序列化后经 JSON 信封跨进程传参）。
 *
 * 注意：`hostSignature` 在宿主侧是代际标识串（非密码学签名）—— 插件无法
 * 也无需独立验证其内容，可信锚是 [HostCallerGuard] 的签名反查 + 本类的
 * 形态 / TTL / 能力 / 一次性 nonce / 会话登记五重校验（B4）。
 */
@Serializable
data class BridgeGrant(
    val callerPackage: String,
    /** 调用方（宿主）APK 签名集 SHA-256（64 位 hex）。 */
    val callerSignerSha256: String,
    val capability: String,
    val sessionId: String,
    /** 一次性随机数（重放即拒绝并记审计）。 */
    val nonce: String,
    val issuedAtEpochMs: Long,
    val expiryEpochMs: Long,
    val hostSignature: String = "",
) {
    fun isExpired(nowEpochMs: Long): Boolean = nowEpochMs >= expiryEpochMs
}

/** 校验结果（人话错误码出口；不抛异常穿透 Binder 线程，ARC-102 FR-002）。 */
sealed interface GrantCheck {
    data class Valid(val grant: BridgeGrant) : GrantCheck
    data class Invalid(val code: String, val reason: String) : GrantCheck
}

/**
 * 凭证校验器（B4 —— 宿主 `SessionGrantIssuer` 的消费侧镜像，纯 JVM 可单测）。
 *
 * 校验序列（任一失败即拒，全部人话错误码）：
 *  ① 形态：callerPackage / sessionId / nonce / hostSignature 非空、签名指纹 64 位 hex、
 *     capability == 本插件注册能力、TTL ≤ [PluginContract.GRANT_TTL_MAX_SEC] 且 expiry 晚于 issuedAt；
 *  ② 过期：`expiryEpochMs` 之外一律拒（E_GRANT_EXPIRED）；
 *  ③ 会话登记：privileged 调用（analyze）必须先经 attachHost 建立会话 ——
 *     宿主 Binder 死亡后 attach 会话被回收，analyze 即拒（E_GRANT_INVALID）；
 *  ④ nonce 一次性：putIfAbsent 原子消耗，重放即拒（E_GRANT_REPLAY）；
 *  ⑤ 会话撤销：detach / onHostDied → 会话与 nonce 收缩（不留孤儿条目）。
 *
 * 宿主重启代际失效（ARC-102 FR-007）由 attach 会话的 TTL 承载：会话过期即
 * 自动出表，宿主重启后必须重新 attach（新 grant），旧会话在插件侧活不过 TTL。
 */
class GrantVerifier(
    private val expectedCapability: String = VirusGuardContract.CAPABILITY_ANTIVIRUS_ENGINE_V1,
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxTtlSec: Int = PluginContract.GRANT_TTL_MAX_SEC,
) {

    private val usedNonces = ConcurrentHashMap<String, NonceUse>()
    private val activeSessions = ConcurrentHashMap<String, SessionRecord>()

    /** nonce 登记项：归属会话 + 过期时刻（清扫依据）。 */
    internal data class NonceUse(val sessionId: String, val expiryEpochMs: Long)

    /** 已建立会话（attach 消费其 grant 后登记；宿主死亡 / detach 即出表）。 */
    internal data class SessionRecord(val attachedAt: Long, val expiryEpochMs: Long)

    /** 会话是否存活（宿主死亡回收 / 会话过期后为 false）。 */
    fun sessionAlive(sessionId: String): Boolean =
        activeSessions[sessionId]?.let { clock() < it.expiryEpochMs } ?: false

    /** 建立会话（attachHost 专用）：形态 → 过期 → nonce 原子消耗 → 登记。 */
    fun attach(grant: BridgeGrant): GrantCheck {
        shapeViolation(grant)?.let { return it }
        val now = clock()
        if (grant.isExpired(now)) {
            return invalid("E_GRANT_EXPIRED", "会话凭证已过期 —— 请宿主重新签发后 attach")
        }
        val consumedBy = usedNonces.putIfAbsent(grant.nonce, NonceUse(grant.sessionId, grant.expiryEpochMs))
        if (consumedBy != null) {
            return invalid("E_GRANT_REPLAY", "attach 凭证 nonce 重放（已拒绝并记审计）")
        }
        sweep(now)
        activeSessions[grant.sessionId] = SessionRecord(attachedAt = now, expiryEpochMs = grant.expiryEpochMs)
        return GrantCheck.Valid(grant)
    }

    /** 特权调用校验（analyze 专用）：形态 → 过期 → nonce 原子消耗 → 会话登记检查。 */
    fun check(grant: BridgeGrant): GrantCheck {
        shapeViolation(grant)?.let { return it }
        val now = clock()
        if (grant.isExpired(now)) {
            return invalid("E_GRANT_EXPIRED", "令牌已过期（已自动重试重新签发）")
        }
        val consumedBy = usedNonces.putIfAbsent(grant.nonce, NonceUse(grant.sessionId, grant.expiryEpochMs))
        if (consumedBy != null) {
            return invalid(
                "E_GRANT_REPLAY",
                if (consumedBy.sessionId == grant.sessionId) "令牌已被使用（nonce 重放），已拒绝并记审计"
                else "nonce 跨会话重放，已拒绝并记审计",
            )
        }
        // 会话登记检查：未 attach / 已过期 / 已被死亡回收一律拒（fail-closed）
        val session = activeSessions[grant.sessionId]
        if (session == null || now >= session.expiryEpochMs) {
            usedNonces.remove(grant.nonce, NonceUse(grant.sessionId, grant.expiryEpochMs))
            sweep(now)
            return invalid("E_GRANT_INVALID", "会话未建立或已被回收（宿主 Binder 死亡 / 会话过期）—— 请重新 attach")
        }
        sweep(now)
        return GrantCheck.Valid(grant)
    }

    /** 撤销会话（detach / 宿主死亡回收）：会话出表 + 该会话的 nonce 全量收缩。 */
    fun revoke(sessionId: String): Int {
        val removed = activeSessions.remove(sessionId)
        usedNonces.entries.removeIf { it.value.sessionId == sessionId }
        return if (removed != null) 1 else 0
    }

    /** 全量失效（灰度关停 / 宿主代际翻转兜底）。 */
    fun invalidateAll(): Int {
        val count = activeSessions.size
        activeSessions.clear()
        usedNonces.clear()
        return count
    }

    /** 机会性清扫：过期 nonce / 过期会话出表（长驻插件不再无界增长）。 */
    private fun sweep(nowEpochMs: Long) {
        usedNonces.entries.removeIf { it.value.expiryEpochMs <= nowEpochMs }
        activeSessions.entries.removeIf { it.value.expiryEpochMs <= nowEpochMs }
    }

    private fun shapeViolation(grant: BridgeGrant): GrantCheck.Invalid? {
        if (grant.callerPackage.isBlank() || grant.sessionId.isBlank() || grant.nonce.isBlank()) {
            return invalid("E_GRANT_INVALID", "凭证五元组不全 —— 拒绝（fail-closed：不猜测）")
        }
        if (!SIGNER_64HEX.matches(grant.callerSignerSha256)) {
            return invalid("E_GRANT_INVALID", "调用方签名指纹应为 64 位 hex —— 凭证非法")
        }
        if (grant.hostSignature.isBlank()) {
            return invalid("E_GRANT_INVALID", "宿主签名标识缺失 —— 凭证非法")
        }
        if (grant.capability != expectedCapability) {
            return invalid("E_CAPABILITY_MISMATCH", "请求的能力未注册：${grant.capability}（本插件提供 $expectedCapability）")
        }
        val ttlMs = grant.expiryEpochMs - grant.issuedAtEpochMs
        if (ttlMs <= 0 || ttlMs > maxTtlSec * 1000L) {
            return invalid("E_GRANT_INVALID", "凭证 TTL 非法（须为正且 ≤ ${maxTtlSec}s）")
        }
        return null
    }

    private fun invalid(code: String, reason: String): GrantCheck.Invalid = GrantCheck.Invalid(code, reason)

    companion object {
        private val SIGNER_64HEX = Regex("^[0-9a-fA-F]{64}$")
    }
}
