package com.abyss.plugin.virusguard.data

import java.util.concurrent.atomic.AtomicLong

/**
 * 内存实现 —— JVM 单测的全流程载体，也是无数据库上下文时的降级实现。
 * 单锁串行化：语义与 SQLite 实现一致（设备上 SQLite 本身串行）。
 */
class InMemoryStores : EventStore, QuarantineStore, ScanRecordStore, SettingsStore, WhitelistStore {
    private val lock = Any()
    private val ids = AtomicLong(1)
    private val events = LinkedHashMap<Long, EventRecord>()
    private val quarantines = LinkedHashMap<Long, QuarantineRecord>()
    private val scans = LinkedHashMap<Long, ScanRecord>()
    private val whitelist = LinkedHashMap<String, Long>()
    private var settingsState: SettingsState = SettingsState()

    /* ── EventStore ─────────────────────────────────────────────────────── */
    override fun insert(event: NewEvent): Long = synchronized(lock) {
        val id = ids.getAndIncrement()
        events[id] = EventRecord(
            id, event.title, event.target, event.family, event.severity, event.action, event.detail, event.createdAt,
        )
        id
    }

    override fun updateAction(id: Long, action: EventAction) = synchronized(lock) {
        events[id]?.let { events[id] = it.copy(action = action) }
        Unit
    }

    override fun delete(id: Long) = synchronized(lock) {
        events.remove(id)
        Unit
    }

    override fun get(id: Long): EventRecord? = synchronized(lock) { events[id] }

    override fun list(limit: Int, action: EventAction?): List<EventRecord> = synchronized(lock) {
        events.values
            .filter { action == null || it.action == action }
            .sortedByDescending { it.createdAt }
            .take(limit)
    }

    override fun countSince(action: EventAction, sinceMs: Long): Int = synchronized(lock) {
        events.values.count { it.action == action && it.createdAt >= sinceMs }
    }

    override fun countByAction(): Map<EventAction, Int> = synchronized(lock) {
        events.values.groupingBy { it.action }.eachCount()
    }

    /* ── QuarantineStore ────────────────────────────────────────────────── */
    override fun insert(entry: NewQuarantine): Long = synchronized(lock) {
        val id = ids.getAndIncrement()
        quarantines[id] = QuarantineRecord(
            id, entry.packageName, entry.sha256, entry.family, entry.confidence, entry.fusedScore,
            entry.method, entry.frozenAt, null,
            entry.apkSnapshotPath, entry.signerSha256, entry.recoveryCode, entry.ruleGeneration,
        )
        id
    }

    override fun markRestored(id: Long, atMs: Long) = synchronized(lock) {
        quarantines[id]?.let { quarantines[id] = it.copy(restoredAt = atMs) }
        Unit
    }

    override fun remove(id: Long) = synchronized(lock) {
        quarantines.remove(id)
        Unit
    }

    override fun active(): List<QuarantineRecord> = synchronized(lock) {
        quarantines.values.filter { it.restoredAt == null }.sortedByDescending { it.frozenAt }
    }

    override fun findByPackage(packageName: String): QuarantineRecord? = synchronized(lock) {
        quarantines.values.lastOrNull { it.packageName == packageName && it.restoredAt == null }
    }

    /* ── ScanRecordStore ────────────────────────────────────────────────── */
    override fun insert(record: ScanRecord): Long = synchronized(lock) {
        val id = if (record.id > 0) record.id else ids.getAndIncrement()
        scans[id] = record.copy(id = id)
        id
    }

    override fun recent(limit: Int): List<ScanRecord> = synchronized(lock) {
        scans.values.sortedByDescending { it.createdAt }.take(limit)
    }

    override fun count(): Int = synchronized(lock) { scans.size }

    /* ── SettingsStore ──────────────────────────────────────────────────── */
    override fun load(): SettingsState = synchronized(lock) { settingsState }

    override fun save(state: SettingsState) = synchronized(lock) {
        settingsState = state
        Unit
    }

    /* ── WhitelistStore ─────────────────────────────────────────────────── */
    override fun add(packageName: String, atMs: Long) = synchronized(lock) {
        whitelist[packageName] = atMs
        Unit
    }

    override fun remove(packageName: String) = synchronized(lock) {
        whitelist.remove(packageName)
        Unit
    }

    override fun all(): List<String> = synchronized(lock) { whitelist.keys.sorted() }

    override fun contains(packageName: String): Boolean = synchronized(lock) { whitelist.containsKey(packageName) }
}
