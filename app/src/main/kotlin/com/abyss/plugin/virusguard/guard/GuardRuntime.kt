package com.abyss.plugin.virusguard.guard

import android.content.Context
import com.abyss.plugin.virusguard.data.EventSource
import com.abyss.plugin.virusguard.data.InMemoryStores
import com.abyss.plugin.virusguard.data.ShieldDb
import com.abyss.plugin.virusguard.data.ShieldRepository
import com.abyss.plugin.virusguard.data.rulepack.PackSource
import com.abyss.plugin.virusguard.data.rulepack.RulePackRepository
import com.abyss.plugin.virusguard.engine.AutoDisposalContext
import com.abyss.plugin.virusguard.engine.CircuitBreaker
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.ShieldAnalyzer
import com.abyss.plugin.virusguard.engine.ShieldRules
import com.abyss.plugin.virusguard.engine.TokenBucket
import com.abyss.plugin.virusguard.pipeline.FileSignatureShardStore
import com.abyss.plugin.virusguard.pipeline.HashBlacklistChecker
import com.abyss.plugin.virusguard.pipeline.HashBlacklistStore
import com.abyss.plugin.virusguard.pipeline.LocalRuleChecker
import com.abyss.plugin.virusguard.pipeline.SignatureDatabase
import com.abyss.plugin.virusguard.pipeline.SignatureDbChecker
import com.abyss.plugin.virusguard.pipeline.SignatureEntry
import com.abyss.plugin.virusguard.pipeline.UserAllowlistChecker
import com.abyss.plugin.virusguard.pipeline.VerdictPipeline
import com.abyss.plugin.virusguard.pipeline.VirusAuditLog
import com.abyss.plugin.virusguard.pipeline.VirusTotalCloudChecker
import java.io.File

/**
 * 进程级装配（手动 DI，与主壳 ServiceRegistry 同纪律）：仓库 / 设置 / 指令通道 / 采集层 /
 * 统一裁决器只在此 new 一次，服务与 UI 共用同一份状态。
 *
 * 宿主管线的三类数据源按「内置种子 + 本地持久化 + 验签规则包」装配：
 *  - 哈希黑名单：Gen-20 内置 hashBlocklist 作内置条目 + `blacklist.txt` 用户条目；
 *  - 特征库：`sigdb/<前缀>.sig` 分片（差量 / 规则包写入），版本与更新时间记在 prefs；
 *  - 云查毒：默认关闭，API Key 只存本应用私有 prefs，只传哈希。
 */
object GuardRuntime {

    lateinit var appContext: Context
        private set
    lateinit var settings: GuardSettings
        private set
    lateinit var repository: ShieldRepository
        private set
    lateinit var runner: ShizukuShellRunner
        private set
    lateinit var collector: ApkCollector
        private set
    lateinit var blacklist: HashBlacklistStore
        private set
    lateinit var signatureDb: SignatureDatabase
        private set
    lateinit var cloud: VirusTotalCloudChecker
        private set
    val audit: VirusAuditLog = VirusAuditLog.shared

    private val allowlist = UserAllowlistChecker()
    private val blacklistChecker = HashBlacklistChecker()
    private val localRules = LocalRuleChecker()
    private lateinit var hostPipeline: VerdictPipeline

    /** 运行期规则（内置 ∪ 验签通过的规则包）；Gen-20 判定只认这一份。 */
    @Volatile
    private var runtimeRules: ShieldRules = ShieldRules.builtin()

    lateinit var scanner: UnifiedScanner
        private set

    fun init(context: Context) {
        if (::appContext.isInitialized) return
        synchronized(this) {
            if (::appContext.isInitialized) return
            appContext = context.applicationContext
            settings = GuardSettings(appContext)
            val db = ShieldDb(appContext)
            repository = ShieldRepository(events = db, quarantine = db, scans = db, settings = db, whitelist = db)
            runner = ShizukuShellRunner()
            collector = ApkCollector(appContext)
            blacklist = HashBlacklistStore().apply {
                ShieldRules.builtin().hashBlocklist.forEach { addBuiltin(it, "内置种子黑名单") }
                val userFile = File(appContext.filesDir, "blacklist.txt")
                if (userFile.isFile) runCatching { importFrom(userFile.readText(), com.abyss.plugin.virusguard.pipeline.BlacklistImportMode.LENIENT) }
            }
            signatureDb = SignatureDatabase(
                dbVersion = appContext.getSharedPreferences(SIG_PREFS, Context.MODE_PRIVATE).getString(KEY_SIG_VERSION, "0.0.0") ?: "0.0.0",
                updatedAtMs = appContext.getSharedPreferences(SIG_PREFS, Context.MODE_PRIVATE).getLong(KEY_SIG_UPDATED, 0L),
                shardStore = FileSignatureShardStore(File(appContext.filesDir, "sigdb")),
            )
            cloud = VirusTotalCloudChecker(
                apiKeyProvider = { appContext.getSharedPreferences(SIG_PREFS, Context.MODE_PRIVATE).getString(KEY_VT_APIKEY, null) },
                bucket = TokenBucket(capacity = 4, refillPerSecond = 4.0 / 60),
                breaker = CircuitBreaker(),
            )
            audit.attachLogDir(File(appContext.filesDir, "guard"))
            rebuildHostPipeline()
            loadRulePacks()
            scanner = UnifiedScanner(hostPipeline) { input, wl ->
                ShieldAnalyzer.pipeline.analyze(input, runtimeRules, System.currentTimeMillis(), wl)
            }
        }
    }

    /** 从持久化数据源重建宿主管线（白名单 / 黑名单 / 规则变更后调用）。 */
    @Synchronized
    fun rebuildHostPipeline() {
        // 哈希白名单：GuardSettings 是唯一写入点，这里全量镜像进检查器
        val snapshot = settings.hashWhitelist
        allowlist.entries().keys.filter { it !in snapshot }.forEach { allowlist.remove(it) }
        snapshot.forEach { if (!allowlist.contains(it)) allowlist.add(it, "用户加入哈希白名单") }
        blacklistChecker.clear()
        blacklist.loadInto(blacklistChecker)
        cloud.enabled = repository.settingsState().cloudIntel
        cloud.networkAvailable = repository.settingsState().cloudIntel
        hostPipeline = VerdictPipeline(
            listOf(
                allowlist,
                blacklistChecker,
                SignatureDbChecker(signatureDb),
                localRules,
                cloud,
            ),
        )
    }

    /** 加载验签通过的规则包（验签失败整包拒绝，绝不部分应用）。 */
    @Synchronized
    fun loadRulePacks(): List<Pair<String, String>> {
        val dir = File(appContext.filesDir, "rulepacks")
        val names = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }
            ?.map { it.name }?.sorted().orEmpty()
        val repo = RulePackRepository(source = PackSource { name -> File(dir, name).takeIf { it.isFile }?.readBytes() })
        val loaded = repo.load(names)
        runtimeRules = loaded.rules
        // 规则包里的哈希黑名单同步进宿主黑名单（内置层，随规则包代际刷新）
        blacklist.loadInto(blacklistChecker)
        return loaded.rejected
    }

    /** 便捷：扫描单个包（null = 包不可读 / 已卸载）。 */
    fun scanPackage(
        packageName: String,
        installerOverride: String? = null,
        deep: Boolean = true,
        auto: AutoDisposalContext = AutoDisposalContext.DISABLED,
    ): UnifiedScanner.Unified? {
        val c = collector.collect(packageName, installerOverride, deep) ?: return null
        val state = repository.settingsState()
        return scanner.scan(
            input = c.input,
            subject = c.subject,
            whitelist = repository.whitelistSnapshot(),
            level = state.protectionLevel,
            auto = auto,
            risk = c.risk,
        )
    }

    /** 全盘扫描（第三方应用；按融合分倒序），每完成一个回调一次。 */
    fun scanAll(
        onProgress: (scanned: Int, total: Int, current: String) -> Unit = { _, _, _ -> },
        shouldStop: () -> Boolean = { false },
    ): List<Pair<ApkCollector.Collected, UnifiedScanner.Unified>> {
        val state = repository.settingsState()
        val whitelist = repository.whitelistSnapshot()
        val targets = collector.thirdPartyPackages()
        val out = mutableListOf<Pair<ApkCollector.Collected, UnifiedScanner.Unified>>()
        targets.forEachIndexed { index, stub ->
            if (shouldStop()) return@forEachIndexed
            onProgress(index + 1, targets.size, stub.packageName)
            val full = collector.collect(stub.packageName) ?: return@forEachIndexed
            val result = scanner.scan(full.input, full.subject, whitelist, state.protectionLevel, AutoDisposalContext.DISABLED, full.risk)
            out += full to result
            if (result.malicious) {
                audit.record(
                    action = VirusAuditLog.Action.SCAN_HIT,
                    verdict = com.abyss.plugin.virusguard.pipeline.Verdict.MALICIOUS,
                    packageName = full.packageName,
                    sha256 = full.apkSha256.orEmpty().ifBlank { result.report.sha256 },
                    operator = VirusAuditLog.Operator.PIPELINE,
                    result = "深度扫描命中",
                    reasons = result.report.signals.map { it.message },
                )
            }
        }
        settings.lastScanAt = System.currentTimeMillis()
        return out.sortedByDescending { it.second.report.fusedScore }
    }

    /** 把一次裁决落到仓库（事件 + 扫描记录），返回事件 id（CLEAN 不产生事件时 null）。 */
    fun persist(unified: UnifiedScanner.Unified, source: EventSource): Long? =
        repository.recordVerdict(unified.report, unified.decision, source)

    /** 特征库写入（规则包 / 差量应用后调用）：按前两位分片落盘 + 版本 / 时间戳 + 缓存刷新。 */
    @Synchronized
    fun installSignatures(entries: List<SignatureEntry>, version: String, updatedAtMs: Long = System.currentTimeMillis()) {
        val store = FileSignatureShardStore(File(appContext.filesDir, "sigdb"))
        entries.groupBy { SignatureDatabase.shardKey(it.sha256) }.forEach { (prefix, list) ->
            val existing = store.readShard(prefix).associateBy { it.sha256 }.toMutableMap()
            list.forEach { existing[it.sha256] = it }
            store.writeShard(prefix, existing.values.toList())
        }
        appContext.getSharedPreferences(SIG_PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_SIG_VERSION, version)
            .putLong(KEY_SIG_UPDATED, updatedAtMs)
            .apply()
        signatureDb.refreshCache()
    }

    /** 用户哈希白名单 / 黑名单变更后调用（持久化 + 管线重建）。 */
    fun onHashWhitelistChanged() {
        rebuildHostPipeline()
    }

    fun onCloudToggleChanged() {
        rebuildHostPipeline()
    }

    fun cloudApiKey(): String? = appContext.getSharedPreferences(SIG_PREFS, Context.MODE_PRIVATE).getString(KEY_VT_APIKEY, null)

    fun setCloudApiKey(key: String?) {
        appContext.getSharedPreferences(SIG_PREFS, Context.MODE_PRIVATE).edit().apply {
            if (key.isNullOrBlank()) remove(KEY_VT_APIKEY) else putString(KEY_VT_APIKEY, key.trim())
        }.apply()
    }

    /** 测试 / 预览用：无 Android 上下文时的内存装配。 */
    fun inMemory(): ShieldRepository = ShieldRepository(
        events = InMemoryStores(), quarantine = InMemoryStores(), scans = InMemoryStores(), settings = InMemoryStores(), whitelist = InMemoryStores(),
    )

    const val SIG_PREFS = "abyss_guard_sig"
    const val KEY_SIG_VERSION = "sigdb_version"
    const val KEY_SIG_UPDATED = "sigdb_updated_at"
    const val KEY_VT_APIKEY = "vt_apikey"
}
