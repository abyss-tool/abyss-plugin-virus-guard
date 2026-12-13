package com.abyss.plugin.virusguard.bridge

import com.abyss.plugin.virusguard.PluginContract
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.engine.VerdictReport
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * 跨 APK 桥接内核（N-PLG-002 —— 协议纯 JVM，Android 服务层只做接线，全部
 * 判定 / 校验逻辑在本类可单测）。
 *
 * 协议（JSON 信封，未知字段忽略，前向兼容）：
 *  - `probe()`：只读探针（宿主 PluginHealthProbe 消费：能力 / API 版本 /
 *    引擎数 / TTL 上限）—— 需要调用方可信，不需要 grant；
 *  - `analyze(envelope)`：`{grant, input}` → 完整 [VerdictReport]（带证据链，
 *    宿主消费后自行编排处置）；grant 单次使用（nonce 原子消耗）；
 *  - `attachHost(grant)`：会话登记（宿主随后 linkToDeath 宿主 token —— 由服务层
 *    执行，内核经 [onHostDied] 回调感知）；
 *  - `detach(sessionId)`：会话撤销。
 *
 * 错误纪律（fail-closed）：任何失败返回 `{ok:false, code, reason}` 人话错误码，
 * 绝不抛异常穿透 Binder 线程；引擎异常 = E_ENGINE_FAILED，不当作放行。
 */
class BridgeCore(
    private val verifier: GrantVerifier,
    /** 调用方可信（服务层注入 HostCallerGuard.currentCallerTrusted()）。 */
    private val callerTrusted: () -> Boolean,
    /** 判定内核接线（默认 Gen-20 管线 + 白名单快照硬短路）。 */
    private val analyzer: (ThreatInput) -> VerdictReport,
    private val engineVersion: String,
    private val engineCount: Int = 10,
    private val clock: () -> Long = System::currentTimeMillis,
    /** 桥接审计出口（Android 侧接落盘；单测收集到列表）。 */
    private val onAudit: (event: String, sessionId: String, detail: String) -> Unit = { _, _, _ -> },
    /** 宿主死亡回调（服务层无需额外动作时留空；A1 接管的判定侧钩子）。 */
    private val onHostDeath: (sessionId: String) -> Unit = {},
) {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    /** 只读探针（宿主存活检测 / 能力发现；无需 grant，需调用方可信）。 */
    fun probe(): String {
        if (!callerTrusted()) return denied("E_DIRECT_BIND_DENIED", DENIED_REASON)
        return json.encodeToString(
            BridgeProbe.serializer(),
            BridgeProbe(
                capability = VirusGuardContract.CAPABILITY_ANTIVIRUS_ENGINE_V1,
                hostApi = PluginContract.HOST_API_VERSION,
                engineVersion = engineVersion,
                engineCount = engineCount,
                grantTtlMaxSec = PluginContract.GRANT_TTL_MAX_SEC,
            ),
        )
    }

    /** 判定入口（特权）：grant 单次使用 + 会话登记校验 + 白名单硬短路后走 Gen-20。 */
    fun analyze(envelopeJson: String): String {
        if (!callerTrusted()) return denied("E_DIRECT_BIND_DENIED", DENIED_REASON)
        val envelope = runCatching { json.decodeFromString(AnalyzeEnvelope.serializer(), envelopeJson) }
            .getOrElse { return denied("E_BRIDGE_MALFORMED", "判定请求解码失败（fail-closed：不猜测）") }
        when (val check = verifier.check(envelope.grant)) {
            is GrantCheck.Invalid -> return denied(check.code, check.reason)
            is GrantCheck.Valid -> Unit
        }
        val report = runCatching { analyzer(envelope.input) }
            .getOrElse { return denied("E_ENGINE_FAILED", "判定内核异常：${it::class.java.simpleName}（fail-closed：不当作放行）") }
        onAudit("analyze", envelope.grant.sessionId, "${envelope.input.target} → ${report.verdict}（置信度 ${report.confidence}%）")
        return json.encodeToString(AnalyzeAck.serializer(), AnalyzeAck(ok = true, report = report))
    }

    /** 会话登记（特权，grant 单次使用）：成功后服务层 linkToDeath 宿主 token。 */
    fun attachHost(grantJson: String): String {
        if (!callerTrusted()) return denied("E_DIRECT_BIND_DENIED", DENIED_REASON)
        val grant = runCatching { json.decodeFromString(BridgeGrant.serializer(), grantJson) }
            .getOrElse { return json.encodeToString(AttachAck.serializer(), AttachAck(ok = false, code = "E_BRIDGE_MALFORMED", reason = "会话凭证解码失败（fail-closed）")) }
        when (val check = verifier.attach(grant)) {
            is GrantCheck.Invalid ->
                return json.encodeToString(AttachAck.serializer(), AttachAck(ok = false, code = check.code, reason = check.reason))
            is GrantCheck.Valid -> Unit
        }
        onAudit("attach", grant.sessionId, "宿主 ${grant.callerPackage} 建立桥接会话（TTL ${grant.expiryEpochMs - grant.issuedAtEpochMs}ms）")
        return json.encodeToString(AttachAck.serializer(), AttachAck(ok = true, sessionId = grant.sessionId))
    }

    /** 会话撤销（detach）：会话与 nonce 收缩（在途调用即刻失效）。 */
    fun detachHost(sessionId: String) {
        if (sessionId.isBlank()) return
        verifier.revoke(sessionId)
        onAudit("detach", sessionId, "宿主主动撤销桥接会话")
    }

    /** 服务销毁：全部桥接会话与 nonce 即刻失效（fail-closed，不保留旧 grant）。 */
    fun shutdown() {
        verifier.invalidateAll()
    }

    /**
     * 宿主 Binder 死亡回收（A1 —— DeathRecipient 的唯一入口）：
     * 会话即刻失效 + 审计。插件不依赖宿主存活 —— 判定内核本来就在本进程，
     * 宿主死了只是「跨 APK 会话断线」，绝不静默装作仍在守护。
     */
    fun onHostDied(sessionId: String) {
        if (sessionId.isBlank()) return
        verifier.revoke(sessionId)
        onAudit("host-died", sessionId, "宿主 Binder 死亡 —— 会话回收（DeathRecipient）；插件侧判定与审计不中断")
        onHostDeath(sessionId)
    }

    private fun denied(code: String, reason: String): String =
        json.encodeToString(AnalyzeAck.serializer(), AnalyzeAck(ok = false, code = code, reason = reason))

    companion object {
        private const val DENIED_REASON = "仅深渊工具主壳（同签名）可跨 APK 调用 —— 已拒绝并记审计"
    }
}

/** probe 载荷（宿主存活探针 / 能力发现消费）。 */
@Serializable
data class BridgeProbe(
    val ok: Boolean = true,
    val capability: String,
    val hostApi: Int,
    val engineVersion: String,
    val engineCount: Int,
    val grantTtlMaxSec: Int,
)

/** analyze 请求信封：宿主签发的 grant + 归一化判定输入。 */
@Serializable
data class AnalyzeEnvelope(
    val grant: BridgeGrant,
    val input: ThreatInput,
)

/** analyze 应答：成功带完整报告（证据链），失败带人话错误码。 */
@Serializable
data class AnalyzeAck(
    val ok: Boolean,
    val report: VerdictReport? = null,
    val code: String? = null,
    val reason: String? = null,
)

/** attachHost 应答。 */
@Serializable
data class AttachAck(
    val ok: Boolean,
    val sessionId: String? = null,
    val code: String? = null,
    val reason: String? = null,
)
