package com.abyss.plugin.virusguard.data

import com.abyss.plugin.virusguard.engine.BuiltInRules
import com.abyss.plugin.virusguard.engine.Gen20Pipeline
import com.abyss.plugin.virusguard.engine.PolicyEngine
import com.abyss.plugin.virusguard.engine.ProtectionLevel
import com.abyss.plugin.virusguard.engine.ShieldAnalyzer
import com.abyss.plugin.virusguard.engine.ThreatInput
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 仓库门面全流程（内存实现）：判定落地 / 隔离恢复 / 白名单 / 统计 / 设置持久化语义。 */
class ShieldRepositoryTest {

    private var now = 1_000_000L
    private val stores = InMemoryStores()
    private val repo = ShieldRepository(stores, stores, stores, stores, stores, clock = { now })

    private val trojan = ThreatInput(
        target = "com.bank.update.svc", kind = com.abyss.plugin.virusguard.engine.TargetKind.APK,
        packageName = "com.bank.update.svc", installerPackage = "com.sideload.store", apkSha256 = "11".repeat(32),
        signerCertSha256 = listOf("22".repeat(32)),
        requestedPermissions = listOf(
            "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW",
        ),
        behaviorFlags = setOf(
            com.abyss.plugin.virusguard.engine.BehaviorFlag.SMS_BURST,
            com.abyss.plugin.virusguard.engine.BehaviorFlag.ACCESSIBILITY_ABUSE,
        ),
    )

    @Test
    fun `恶意样本 标准档 - 落扫描记录与已拦截事件 统计正确`() {
        val report = ShieldAnalyzer.analyze(trojan)
        assertEquals(ThreatVerdict.MALICIOUS, report.verdict)
        val id = repo.recordVerdict(report, PolicyEngine.decide(report, ProtectionLevel.STANDARD), EventSource.INSTALL)
        assertNotNull(id)
        val event = repo.event(id!!)!!
        assertEquals(EventAction.BLOCKED, event.action)
        assertEquals(EventSeverity.CRITICAL, event.severity)
        assertEquals("banking-trojan", event.family)
        assertTrue(event.title.contains("安装会话已拦截"))
        assertTrue(event.detail.contains("置信度"))
        assertTrue(event.detail.contains("不会静默卸载"))
        assertEquals(1, repo.recentScans().size)
        assertEquals(1, repo.stats().scannedTotal)
        assertEquals(1, repo.stats().blockedToday)
        assertEquals(0, repo.stats().quarantined)
        // 报告 JSON 可逆
        val decoded = ReportJson.decode(repo.recentScans().single().reportJson)!!
        assertEquals(report.verdict, decoded.verdict)
        assertEquals(report.engines.map { it.score }, decoded.engines.map { it.score })
        assertEquals(report.traces, decoded.traces)
    }

    @Test
    fun `安全样本 - 只落扫描记录不产生事件`() {
        val report = ShieldAnalyzer.analyze(
            ThreatInput("com.android.settings", com.abyss.plugin.virusguard.engine.TargetKind.APK, packageName = "com.android.settings",
                signerCertSha256 = listOf(BuiltInRules.RULES.certTrustlist.first())),
        )
        assertEquals(ThreatVerdict.CLEAN, report.verdict)
        assertNull(repo.recordVerdict(report, PolicyEngine.decide(report, ProtectionLevel.STANDARD), EventSource.SCAN))
        assertEquals(0, repo.events().size)
        assertEquals(1, repo.stats().scannedTotal)
    }

    @Test
    fun `封锁档 - 判定即隔离 事件为已隔离 恢复后解除且不自动进白名单`() {
        val report = ShieldAnalyzer.analyze(trojan)
        val id = repo.recordVerdict(report, PolicyEngine.decide(report, ProtectionLevel.LOCKDOWN), EventSource.GUARD)!!
        assertEquals(EventAction.QUARANTINED, repo.event(id)!!.action)
        val q = repo.activeQuarantine().single()
        assertEquals("com.bank.update.svc", q.packageName)
        assertEquals(QuarantineMethod.DISABLE_COMPONENTS, q.method)
        assertEquals(1, repo.stats().quarantined)

        now += 5_000
        assertTrue(repo.restoreQuarantine(q.id))
        assertTrue(repo.activeQuarantine().isEmpty())
        assertEquals(EventAction.ALLOWED, repo.event(id)!!.action)
        assertFalse("恢复 ≠ 信任", repo.isTrusted("com.bank.update.svc"))
        assertFalse("已恢复的记录不能再恢复", repo.restoreQuarantine(q.id))
    }

    @Test
    fun `待处理事件 - 用户显式隔离 再放行并信任进入白名单`() {
        val report = ShieldAnalyzer.analyze(ThreatInput.ofUrl("http://alipay-account.verify-free.top/login"))
        val decision = PolicyEngine.decide(report, ProtectionLevel.BASIC)
        val id = repo.recordVerdict(report, decision, EventSource.SCAN)!!
        assertEquals(EventAction.PENDING, repo.event(id)!!.action)
        assertEquals(1, repo.stats().pending)

        assertTrue(repo.quarantineEvent(id))
        assertEquals(EventAction.QUARANTINED, repo.event(id)!!.action)
        assertEquals(1, repo.activeQuarantine().size)
        assertFalse("已隔离事件不能再次隔离", repo.quarantineEvent(id))

        assertTrue(repo.allowAndTrust(id))
        assertEquals(EventAction.ALLOWED, repo.event(id)!!.action)
        assertTrue(repo.isTrusted("alipay-account.verify-free.top".let { repo.event(id)!!.target }))
        assertEquals(1, repo.stats().allowed)

        repo.removeFromWhitelist(repo.event(id)!!.target)
        assertFalse(repo.isTrusted(repo.event(id)!!.target))
    }

    @Test
    fun `事件过滤与计数 - 按 action 过滤 时间倒序`() {
        val pipeline = Gen20Pipeline()
        repeat(3) {
            val r = pipeline.analyze(trojan.copy(target = "com.bank.update.svc$it", packageName = "com.bank.update.svc$it"))
            now += 1_000
            repo.recordVerdict(r.copy(createdAt = now), PolicyEngine.decide(r, ProtectionLevel.STANDARD), EventSource.INSTALL)
        }
        now += 1_000
        val phishing = pipeline.analyze(ThreatInput.ofUrl("http://x.verify-free.top/"))
        repo.recordVerdict(phishing.copy(createdAt = now), PolicyEngine.decide(phishing, ProtectionLevel.BASIC), EventSource.SCAN)
        assertEquals(4, repo.events().size)
        assertEquals(3, repo.events(action = EventAction.BLOCKED).size)
        assertEquals(1, repo.events(action = EventAction.PENDING).size)
        val all = repo.events()
        assertTrue(all.zipWithNext().all { (a, b) -> a.createdAt >= b.createdAt })
        assertEquals(3, repo.stats().blockedToday)
        assertEquals(4, repo.stats().eventsTotal)
        assertEquals(3, repo.events(limit = 3).size)
    }

    @Test
    fun `设置 - 默认安全 持久化往返 字段级更新`() {
        val defaults = repo.settingsState()
        assertEquals(ProtectionLevel.STANDARD, defaults.protectionLevel)
        assertFalse("云情报默认关闭", defaults.cloudIntel)
        assertTrue(defaults.notify)
        repo.updateSettings(defaults.copy(protectionLevel = ProtectionLevel.STRICT, cloudIntel = true))
        val loaded = repo.settingsState()
        assertEquals(ProtectionLevel.STRICT, loaded.protectionLevel)
        assertTrue(loaded.cloudIntel)
        assertEquals(defaults.copy(protectionLevel = ProtectionLevel.STRICT, cloudIntel = true), loaded)
    }

    @Test
    fun `报告 JSON - 损坏文本返回 null 而非崩溃`() {
        assertNull(ReportJson.decode("{not json"))
        assertNull(ReportJson.decode(""))
    }

    @Test
    fun `忽略事件 - 删除后不再计入统计`() {
        val report = ShieldAnalyzer.analyze(trojan)
        val id = repo.recordVerdict(report, PolicyEngine.decide(report, ProtectionLevel.STANDARD), EventSource.INSTALL)!!
        repo.dismissEvent(id)
        assertNull(repo.event(id))
        assertEquals(0, repo.stats().eventsTotal)
    }
}
