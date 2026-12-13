package com.abyss.plugin.virusguard.engine

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 病毒白名单单一事实源（N-WL-001）+ 硬短路测试。
 *
 * 「好使」的可测定义逐条落地：签名主键冒名全拒（改包名 / 改名 / 重签名）、
 * 硬短路高于决定性证据与封锁档、legacy 迁移不自动放行、快照代际单调、
 * 移出即刻失去豁免。
 */
class WhitelistLedgerTest {

    private var now = 1_000_000L
    private val ledger = WhitelistLedger(clock = { now })

    private val cert = "22".repeat(32)
    private val colonCert = cert.chunked(2).joinToString(":")

    private val trojan = ThreatInput(
        target = "com.bank.update.svc", kind = TargetKind.APK,
        packageName = "com.bank.update.svc", apkSha256 = "11".repeat(32),
        signerCertSha256 = listOf(cert),
        requestedPermissions = listOf(
            "android.permission.SEND_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ),
        behaviorFlags = setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.ACCESSIBILITY_ABUSE),
    )

    @Test
    fun `证书加白 - 豁免双作用域且代际单调递增`() {
        ledger.addByCertificate(colonCert, "com.bank.update.svc")
        val scopes = ledger.exemptScopesFor(cert, "com.bank.update.svc")
        assertEquals(setOf(WhitelistScope.SCAN_EXEMPT, WhitelistScope.AUTO_ACTION_EXEMPT), scopes)
        assertEquals(1, ledger.generation)
        ledger.removeByCertificate(cert)
        assertEquals(2, ledger.generation)
        assertTrue(ledger.exemptScopesFor(cert, "com.bank.update.svc").isEmpty())
    }

    @Test
    fun `冒名反例 - 改包名蹭白不生效（证书命中但包名不符 = 空豁免）`() {
        ledger.addByCertificate(cert, "com.trusted.app")
        // 同证书但包名对不上：包名迁移必须显式走 addByCertificate（审计）
        assertTrue(ledger.exemptScopesFor(cert, "com.other.app").isEmpty())
    }

    @Test
    fun `冒名反例 - 重签名与换证书蹭白不生效`() {
        ledger.addByCertificate(cert, "com.trusted.app")
        val forged = "33".repeat(32)
        assertTrue(ledger.exemptScopesFor(forged, "com.trusted.app").isEmpty())
        assertTrue(ledger.exemptScopesFor(null, "com.trusted.app").isEmpty())
        assertTrue(ledger.exemptScopesFor("", "com.trusted.app").isEmpty())
    }

    @Test
    fun `同证书改名升级 - 自动迁移（信任延续，包名字段被替换）`() {
        ledger.addByCertificate(cert, "com.trusted.app")
        val migrated = ledger.addByCertificate(cert, "com.trusted.app.v2")
        assertEquals("com.trusted.app.v2", migrated.packageName)
        assertEquals(1, ledger.all().size)
        assertTrue(WhitelistScope.SCAN_EXEMPT in ledger.exemptScopesFor(cert, "com.trusted.app.v2"))
        assertTrue(ledger.exemptScopesFor(cert, "com.trusted.app").isEmpty())
    }

    @Test
    fun `legacy 迁移 - 待确认条目不授予任何豁免（不自动放行也不自动丢弃）`() {
        ledger.importLegacyPackage("com.legacy.pkg")
        assertEquals(1, ledger.pendingConfirmCount())
        assertTrue(ledger.exemptScopesFor(cert, "com.legacy.pkg").isEmpty())
        val entry = ledger.all().single()
        assertNull(entry.signerCertSha256)
        assertFalse(entry.confirmed)
        assertTrue(entry.scopes.isEmpty())
    }

    @Test
    fun `非法证书形态 - fail-closed 拒绝登记`() {
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
            ledger.addByCertificate("short", "com.any.app")
        }
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
            ledger.addByCertificate("zz".repeat(32), "com.any.app") // 非 hex
        }
        assertEquals(0, ledger.generation)
    }

    @Test
    fun `移出白名单 - 即刻失去豁免（消费方按代际可见）`() {
        ledger.addByCertificate(cert, "com.bank.update.svc")
        val before = ledger.snapshot()
        ledger.removeByPackage("com.bank.update.svc")
        val after = ledger.snapshot()
        assertTrue(before.generation < after.generation)
        assertTrue(ledger.exemptScopesFor(cert, "com.bank.update.svc").isEmpty())
    }

    @Test
    fun `快照 JSON 往返 - 下发载体不丢字段`() {
        ledger.addByCertificate(colonCert, "com.bank.update.svc")
        val snap = ledger.snapshot()
        val text = Json { encodeDefaults = true }.encodeToString(WhitelistSnapshot.serializer(), snap)
        val back = Json { ignoreUnknownKeys = true }.decodeFromString(WhitelistSnapshot.serializer(), text)
        assertEquals(snap, back)
        assertEquals(cert, back.entries.single().signerCertSha256) // 冒号形态已归一
    }

    /* ── 硬短路（融合器之前，§5「好使」第 3 条）────────────────────────── */

    @Test
    fun `硬短路 - 决定性恶意 + 封锁档 + 证书命中 - 判定 CLEAN 且引擎一个不跑`() {
        ledger.addByCertificate(cert, "com.bank.update.svc")
        val report = ShieldAnalyzer.analyze(trojan, ledger.snapshot())
        assertEquals(ThreatVerdict.CLEAN, report.verdict)
        assertTrue(report.whitelisted)
        assertTrue(report.engines.isEmpty())
        assertEquals("whitelist-ledger", report.signals.first().source)
        assertTrue(report.signals.first().message.contains("硬短路"))
        // 硬短路高于档位与自动处置：即使封锁档也是 ALLOW
        assertEquals(DisposalAction.ALLOW, PolicyEngine.decide(report, ProtectionLevel.LOCKDOWN).action)
    }

    @Test
    fun `无快照 - 既有 M1 路径语义不变（不误伤存量行为）`() {
        // 对照组：同一恶意输入、无白名单快照 → 仍按 Gen-20 正常判恶意
        val report = ShieldAnalyzer.analyze(trojan)
        assertEquals(ThreatVerdict.MALICIOUS, report.verdict)
        assertFalse(report.whitelisted)
        assertTrue(report.engines.isNotEmpty())
    }

    @Test
    fun `快照在但证书不命中 - 不短路（fail-closed 不放大信任）`() {
        ledger.addByCertificate("44".repeat(32), "com.other.app")
        val report = ShieldAnalyzer.analyze(trojan, ledger.snapshot())
        assertEquals(ThreatVerdict.MALICIOUS, report.verdict)
        assertFalse(report.whitelisted)
    }
}
