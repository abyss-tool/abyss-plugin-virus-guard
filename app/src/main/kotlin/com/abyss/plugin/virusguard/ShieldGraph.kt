package com.abyss.plugin.virusguard

import android.content.Context
import com.abyss.plugin.virusguard.data.ShieldDb
import com.abyss.plugin.virusguard.data.ShieldRepository
import com.abyss.plugin.virusguard.scan.PackageSignalCollector

/**
 * 手动依赖图（与主壳 ServiceRegistry 同语义：显式、可测、无框架）。
 * 单进程单实例；进程重建（含守护服务与 UI 同进程）时按需初始化一次。
 */
object ShieldGraph {

    @Volatile
    private var initialized = false

    lateinit var repository: ShieldRepository
        private set

    lateinit var collector: PackageSignalCollector
        private set

    fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            val app = context.applicationContext
            val db = ShieldDb(app)
            repository = ShieldRepository(db, db, db, db, db)
            collector = PackageSignalCollector(app.packageManager)
            initialized = true
        }
    }
}
