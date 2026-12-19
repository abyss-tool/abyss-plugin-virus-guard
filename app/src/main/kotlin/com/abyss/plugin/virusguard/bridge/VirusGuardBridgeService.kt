package com.abyss.plugin.virusguard.bridge

import android.app.Service
import android.content.Intent
import android.os.IBinder
import com.abyss.plugin.virusguard.PluginContract
import com.abyss.plugin.virusguard.data.ShieldDb
import com.abyss.plugin.virusguard.data.ShieldRepository
import com.abyss.plugin.virusguard.engine.ShieldAnalyzer
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import kotlinx.serialization.json.Json

/**
 * 跨 APK AIDL 双向桥服务（N-PLG-002 / PLG-008 —— FEAT-045 A 组的插件侧接线）。
 *
 * 「两个 APK 之间根本没有线」的断点在此补上：宿主（主壳）经
 * `PluginContract.ACTION_PLUGIN` 绑定本服务，按 [IAntivirusBridge] 契约消费
 * Gen-20 判定内核。纪律（与 abyss-plugin-linux 的 LinuxRuntimeService 同构）：
 *
 *  - **onBind 只校验 action**（常量级防护）；调用方 uid 反查在 AIDL 方法体内做
 *    （`Binder.getCallingUid()` 在 onBind 里查到的是 system uid）；
 *  - 每个 AIDL 入口先过 [HostCallerGuard]（签名指纹 pin，fail-closed）；
 *    privileged 调用另需宿主签发的 SessionGrant（nonce 一次性 / TTL ≤ 300s）；
 *  - attachHost 成功后 linkToDeath 宿主 token —— 宿主进程死亡 ≤ 即时回收会话
 *    （A1 双向死亡检测的插件侧半边；宿主侧对插件的死亡监听由宿主 bindService 生命周期承载）；
 *  - 绑定型服务，无常驻循环（判定在调用线程同步完成；保活与前台化不属本服务的职责）。
 */
class VirusGuardBridgeService : Service() {

    private lateinit var guard: HostCallerGuard
    private lateinit var core: BridgeCore
    private lateinit var repository: ShieldRepository
    private lateinit var auditFile: File

    /** 宿主死亡监听登记（sessionId → recipient），detach 时解除。 */
    private val deathWatchers = ConcurrentHashMap<String, Pair<IBinder, IBinder.DeathRecipient>>()

    override fun onCreate() {
        super.onCreate()
        guard = HostCallerGuard(packageManager)
        val db = ShieldDb(this)
        repository = ShieldRepository(
            events = db,
            quarantine = db,
            scans = db,
            settings = db,
            whitelist = db,
        )
        auditFile = File(filesDir, "bridge_audit.log")
        core = BridgeCore(
            verifier = GrantVerifier(),
            callerTrusted = { guard.currentCallerTrusted() },
            analyzer = { input ->
                // 判定接线：白名单快照硬短路（N-WL-001）→ Gen-20 十引擎融合
                ShieldAnalyzer.analyze(input, repository.whitelistSnapshot())
            },
            engineVersion = pluginVersion(),
            // 探针如实上报引擎数（随管线扩容自动跟随，不再手写常量漂移）
            engineCount = ShieldAnalyzer.pipeline.engineCount,
            onAudit = { event, sessionId, detail -> appendAudit(event, sessionId, detail) },
        )
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (intent?.action != PluginContract.ACTION_PLUGIN) return null
        return binder
    }

    override fun onDestroy() {
        // 服务销毁 = 全部桥接会话即刻失效（fail-closed，不保留旧 grant）
        core.shutdown()
        super.onDestroy()
    }

    private val binder = object : IAntivirusBridge.Stub() {

        override fun probe(): String = core.probe()

        override fun analyze(envelopeJson: String?): String = core.analyze(envelopeJson.orEmpty())

        override fun attachHost(hostToken: IBinder?, grantJson: String?): String {
            val ack = core.attachHost(grantJson.orEmpty())
            // 会话登记成功才挂宿主死亡监听（A1）：宿主 token 死亡 → 会话即时回收
            val sessionId = ack.sessionId()
            val token = hostToken
            if (ack.isOk() && sessionId != null && token != null && token.isBinderAlive && token.pingBinder()) {
                val recipient = object : IBinder.DeathRecipient {
                    override fun binderDied() {
                        deathWatchers.remove(sessionId)
                        core.onHostDied(sessionId)
                    }
                }
                // 与主仓 NexusRuntimeMonitor 同款纪律：linkToDeath 结果不作为
                // 条件表达式（成功即登记；失败时宿主 token 自然老化，attach 会话 TTL 兜底）
                runCatching { token.linkToDeath(recipient, 0) }
                    .onSuccess { deathWatchers[sessionId] = token to recipient }
            }
            return ack
        }

        override fun detach(sessionId: String?) {
            if (sessionId == null) return
            core.detachHost(sessionId)
            deathWatchers.remove(sessionId)?.let { (token, recipient) ->
                runCatching { token.unlinkToDeath(recipient, 0) }
            }
        }
    }

    /** 已装插件版本（versionName 的唯一事实源 = 仓库根 plugin.json，构建期注入）。 */
    private fun pluginVersion(): String =
        runCatching { packageManager.getPackageInfo(packageName, 0).versionName }.getOrNull() ?: "0"

    /** 桥接审计：追加式单行文本（attach / analyze / 死亡回收全可回溯；与 audit.log 同目录）。 */
    private fun appendAudit(event: String, sessionId: String, detail: String) {
        runCatching {
            auditFile.appendText(
                "at=${System.currentTimeMillis()} event=$event session=$sessionId detail=$detail" + System.lineSeparator(),
            )
        }
    }

    /** ack.ok 读取（服务层不重复解析协议，只消费标记字段）。 */
    private fun String.isOk(): Boolean =
        runCatching { Json { ignoreUnknownKeys = true }.decodeFromString(AttachAck.serializer(), this).ok }
            .getOrDefault(false)

    private fun String.sessionId(): String? =
        runCatching { Json { ignoreUnknownKeys = true }.decodeFromString(AttachAck.serializer(), this).sessionId }
            .getOrNull()
}
