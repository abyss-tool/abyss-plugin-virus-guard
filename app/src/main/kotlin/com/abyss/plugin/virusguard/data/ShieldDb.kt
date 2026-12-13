package com.abyss.plugin.virusguard.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.abyss.plugin.virusguard.engine.TargetKind
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import kotlinx.serialization.json.Json

/**
 * SQLite 实现 —— 设备上的持久化载体，与 [InMemoryStores] 同契约。
 *
 * 纪律：
 *  - 单库单连接串行（SQLite 本身串行 + 显式锁），语义与内存实现一致；
 *  - 枚举以 name 存储（新增枚举值向后兼容），解析失败回落默认值而不是崩溃；
 *  - 设置以 JSON 整体落盘（新增字段有默认值即可前向兼容）。
 */
class ShieldDb(
    context: Context,
    name: String? = "virusguard.db",
) : SQLiteOpenHelper(context, name, null, VERSION), EventStore, QuarantineStore, ScanRecordStore, SettingsStore, WhitelistStore {

    private val lock = Any()

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, target TEXT NOT NULL, " +
                "family TEXT, severity TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL)",
        )
        db.execSQL("CREATE INDEX idx_events_created ON events(created_at)")
        db.execSQL(
            "CREATE TABLE quarantine (id INTEGER PRIMARY KEY AUTOINCREMENT, package_name TEXT NOT NULL, " +
                "sha256 TEXT NOT NULL, family TEXT, confidence INTEGER NOT NULL, fused_score INTEGER NOT NULL, " +
                "method TEXT NOT NULL, frozen_at INTEGER NOT NULL, restored_at INTEGER, " +
                "apk_snapshot_path TEXT, signer_sha256 TEXT, recovery_code TEXT, rule_generation INTEGER)",
        )
        db.execSQL(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, kind TEXT NOT NULL, " +
                "verdict TEXT NOT NULL, confidence INTEGER NOT NULL, fused_score INTEGER NOT NULL, family TEXT, " +
                "sha256 TEXT NOT NULL, report_json TEXT NOT NULL, duration_ms INTEGER NOT NULL, created_at INTEGER NOT NULL)",
        )
        db.execSQL("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execSQL("CREATE TABLE whitelist (package_name TEXT PRIMARY KEY, added_at INTEGER NOT NULL)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // v1 → v2：卸载快照四列（N-VIR-007 C5 —— APK 副本 / 签名指纹 / 恢复码 / 规则世代）。
        // 逐列 ALTER，禁止 drop-recreate（隔离与审计数据不可丢）。
        if (oldVersion < 2) {
            db.execSQL("ALTER TABLE quarantine ADD COLUMN apk_snapshot_path TEXT")
            db.execSQL("ALTER TABLE quarantine ADD COLUMN signer_sha256 TEXT")
            db.execSQL("ALTER TABLE quarantine ADD COLUMN recovery_code TEXT")
            db.execSQL("ALTER TABLE quarantine ADD COLUMN rule_generation INTEGER")
        }
    }

    /* ── EventStore ─────────────────────────────────────────────────────── */

    override fun insert(event: NewEvent): Long = synchronized(lock) {
        writableDatabase.insertOrThrow("events", null, ContentValues().apply {
            put("title", event.title)
            put("target", event.target)
            put("family", event.family)
            put("severity", event.severity.name)
            put("action", event.action.name)
            put("detail", event.detail)
            put("created_at", event.createdAt)
        })
    }

    override fun updateAction(id: Long, action: EventAction) = synchronized(lock) {
        writableDatabase.update("events", ContentValues().apply { put("action", action.name) }, "id = ?", arrayOf(id.toString()))
        Unit
    }

    override fun delete(id: Long) = synchronized(lock) {
        writableDatabase.delete("events", "id = ?", arrayOf(id.toString()))
        Unit
    }

    override fun get(id: Long): EventRecord? = synchronized(lock) {
        readableDatabase.query("events", EVENT_COLS, "id = ?", arrayOf(id.toString()), null, null, null).use { c ->
            if (c.moveToFirst()) readEvent(c) else null
        }
    }

    override fun list(limit: Int, action: EventAction?): List<EventRecord> = synchronized(lock) {
        val selection = if (action == null) null else "action = ?"
        val args = if (action == null) null else arrayOf(action.name)
        readableDatabase.query("events", EVENT_COLS, selection, args, null, null, "created_at DESC", limit.toString()).use { c ->
            buildList { while (c.moveToNext()) add(readEvent(c)) }
        }
    }

    override fun countSince(action: EventAction, sinceMs: Long): Int = synchronized(lock) {
        readableDatabase.rawQuery(
            "SELECT COUNT(*) FROM events WHERE action = ? AND created_at >= ?", arrayOf(action.name, sinceMs.toString()),
        ).use { c -> if (c.moveToFirst()) c.getInt(0) else 0 }
    }

    override fun countByAction(): Map<EventAction, Int> = synchronized(lock) {
        readableDatabase.rawQuery("SELECT action, COUNT(*) FROM events GROUP BY action", null).use { c ->
            buildMap {
                while (c.moveToNext()) {
                    runCatching { EventAction.valueOf(c.getString(0)) }.getOrNull()?.let { put(it, c.getInt(1)) }
                }
            }
        }
    }

    /* ── QuarantineStore ────────────────────────────────────────────────── */

    override fun insert(entry: NewQuarantine): Long = synchronized(lock) {
        writableDatabase.insertOrThrow("quarantine", null, ContentValues().apply {
            put("package_name", entry.packageName)
            put("sha256", entry.sha256)
            put("family", entry.family)
            put("confidence", entry.confidence)
            put("fused_score", entry.fusedScore)
            put("method", entry.method.name)
            put("frozen_at", entry.frozenAt)
            put("apk_snapshot_path", entry.apkSnapshotPath)
            put("signer_sha256", entry.signerSha256)
            put("recovery_code", entry.recoveryCode)
            put("rule_generation", entry.ruleGeneration)
        })
    }

    override fun markRestored(id: Long, atMs: Long) = synchronized(lock) {
        writableDatabase.update("quarantine", ContentValues().apply { put("restored_at", atMs) }, "id = ?", arrayOf(id.toString()))
        Unit
    }

    override fun remove(id: Long) = synchronized(lock) {
        writableDatabase.delete("quarantine", "id = ?", arrayOf(id.toString()))
        Unit
    }

    override fun active(): List<QuarantineRecord> = synchronized(lock) {
        readableDatabase.query("quarantine", QUARANTINE_COLS, "restored_at IS NULL", null, null, null, "frozen_at DESC").use { c ->
            buildList { while (c.moveToNext()) add(readQuarantine(c)) }
        }
    }

    override fun findByPackage(packageName: String): QuarantineRecord? = synchronized(lock) {
        readableDatabase.query(
            "quarantine", QUARANTINE_COLS, "package_name = ? AND restored_at IS NULL", arrayOf(packageName), null, null, "frozen_at DESC", "1",
        ).use { c -> if (c.moveToFirst()) readQuarantine(c) else null }
    }

    /* ── ScanRecordStore ────────────────────────────────────────────────── */

    override fun insert(record: ScanRecord): Long = synchronized(lock) {
        writableDatabase.insertOrThrow("scans", null, ContentValues().apply {
            put("target", record.target)
            put("kind", record.kind.name)
            put("verdict", record.verdict.name)
            put("confidence", record.confidence)
            put("fused_score", record.fusedScore)
            put("family", record.family)
            put("sha256", record.sha256)
            put("report_json", record.reportJson)
            put("duration_ms", record.durationMs)
            put("created_at", record.createdAt)
        })
    }

    override fun recent(limit: Int): List<ScanRecord> = synchronized(lock) {
        readableDatabase.query("scans", SCAN_COLS, null, null, null, null, "created_at DESC", limit.toString()).use { c ->
            buildList { while (c.moveToNext()) add(readScan(c)) }
        }
    }

    override fun count(): Int = synchronized(lock) {
        readableDatabase.rawQuery("SELECT COUNT(*) FROM scans", null).use { c -> if (c.moveToFirst()) c.getInt(0) else 0 }
    }

    /* ── SettingsStore ──────────────────────────────────────────────────── */

    override fun load(): SettingsState = synchronized(lock) {
        readableDatabase.query("settings", arrayOf("value"), "key = ?", arrayOf(SETTINGS_KEY), null, null, null).use { c ->
            if (!c.moveToFirst()) return@synchronized SettingsState()
            runCatching { json.decodeFromString(SettingsState.serializer(), c.getString(0)) }.getOrElse { SettingsState() }
        }
    }

    override fun save(state: SettingsState) = synchronized(lock) {
        val value = json.encodeToString(SettingsState.serializer(), state)
        writableDatabase.insertWithOnConflict(
            "settings", null, ContentValues().apply { put("key", SETTINGS_KEY); put("value", value) },
            SQLiteDatabase.CONFLICT_REPLACE,
        )
        Unit
    }

    /* ── WhitelistStore ─────────────────────────────────────────────────── */

    override fun add(packageName: String, atMs: Long) = synchronized(lock) {
        writableDatabase.insertWithOnConflict(
            "whitelist", null, ContentValues().apply { put("package_name", packageName); put("added_at", atMs) },
            SQLiteDatabase.CONFLICT_REPLACE,
        )
        Unit
    }

    override fun remove(packageName: String) = synchronized(lock) {
        writableDatabase.delete("whitelist", "package_name = ?", arrayOf(packageName))
        Unit
    }

    override fun all(): List<String> = synchronized(lock) {
        readableDatabase.query("whitelist", arrayOf("package_name"), null, null, null, null, "added_at DESC").use { c ->
            buildList { while (c.moveToNext()) add(c.getString(0)) }
        }
    }

    override fun contains(packageName: String): Boolean = synchronized(lock) {
        readableDatabase.query("whitelist", arrayOf("package_name"), "package_name = ?", arrayOf(packageName), null, null, "1").use { c -> c.moveToFirst() }
    }

    /* ── 行读取 ─────────────────────────────────────────────────────────── */

    private fun readEvent(c: android.database.Cursor): EventRecord = EventRecord(
        id = c.getLong(0),
        title = c.getString(1),
        target = c.getString(2),
        family = if (c.isNull(3)) null else c.getString(3),
        severity = enumOr(c.getString(4), EventSeverity.INFO),
        action = enumOr(c.getString(5), EventAction.PENDING),
        detail = c.getString(6),
        createdAt = c.getLong(7),
    )

    private fun readQuarantine(c: android.database.Cursor): QuarantineRecord = QuarantineRecord(
        id = c.getLong(0),
        packageName = c.getString(1),
        sha256 = c.getString(2),
        family = if (c.isNull(3)) null else c.getString(3),
        confidence = c.getInt(4),
        fusedScore = c.getInt(5),
        method = enumOr(c.getString(6), QuarantineMethod.DISABLE_COMPONENTS),
        frozenAt = c.getLong(7),
        restoredAt = if (c.isNull(8)) null else c.getLong(8),
        apkSnapshotPath = if (c.isNull(9)) null else c.getString(9),
        signerSha256 = if (c.isNull(10)) null else c.getString(10),
        recoveryCode = if (c.isNull(11)) null else c.getString(11),
        ruleGeneration = if (c.isNull(12)) null else c.getLong(12),
    )

    private fun readScan(c: android.database.Cursor): ScanRecord = ScanRecord(
        id = c.getLong(0),
        target = c.getString(1),
        kind = enumOr(c.getString(2), TargetKind.APK),
        verdict = enumOr(c.getString(3), ThreatVerdict.UNKNOWN),
        confidence = c.getInt(4),
        fusedScore = c.getInt(5),
        family = if (c.isNull(6)) null else c.getString(6),
        sha256 = c.getString(7),
        reportJson = c.getString(8),
        durationMs = c.getLong(9),
        createdAt = c.getLong(10),
    )

    private inline fun <reified T : Enum<T>> enumOr(name: String, fallback: T): T =
        runCatching { enumValueOf<T>(name) }.getOrDefault(fallback)

    companion object {
        const val VERSION = 2
        private const val SETTINGS_KEY = "shield_settings"
        private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        private val EVENT_COLS = arrayOf("id", "title", "target", "family", "severity", "action", "detail", "created_at")
        private val QUARANTINE_COLS =
            arrayOf("id", "package_name", "sha256", "family", "confidence", "fused_score", "method", "frozen_at", "restored_at", "apk_snapshot_path", "signer_sha256", "recovery_code", "rule_generation")
        private val SCAN_COLS =
            arrayOf("id", "target", "kind", "verdict", "confidence", "fused_score", "family", "sha256", "report_json", "duration_ms", "created_at")
    }
}
