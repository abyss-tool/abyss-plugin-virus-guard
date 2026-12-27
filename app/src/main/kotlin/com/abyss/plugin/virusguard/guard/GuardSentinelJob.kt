package com.abyss.plugin.virusguard.guard

import android.app.job.JobParameters
import android.app.job.JobService

/** 周期自愈任务（JobScheduler）：应用被普通后台清理扫掉后，系统按周期回调把守护服务重新拉起。 */
class GuardSentinelJob : JobService() {

    override fun onStartJob(params: JobParameters?): Boolean {
        runCatching { GuardSentinel.revive(this) }
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean = false
}
