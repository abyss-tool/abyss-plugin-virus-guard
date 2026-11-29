package com.abyss.plugin.virusguard.engine

/**
 * 令牌桶限流器 —— 云情报配额的本地守门员。
 *
 * VirusTotal 免费额度 4 req/min / 500 req/day；没有限流器，一次全盘扫描就能
 * 把全天配额烧光。容量 [capacity]、每秒补充 [refillPerSecond]；时钟可注入，
 * 纯 JVM 可单测。
 */
class TokenBucket(
    private val capacity: Int,
    private val refillPerSecond: Double,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private var tokens: Double = capacity.toDouble()
    private var lastRefillMs: Long = clock()

    @Synchronized
    fun tryAcquire(permits: Int = 1): Boolean {
        refill()
        if (tokens >= permits) {
            tokens -= permits
            return true
        }
        return false
    }

    @Synchronized
    fun available(): Int {
        refill()
        return tokens.toInt()
    }

    private fun refill() {
        val now = clock()
        val elapsed = ((now - lastRefillMs).coerceAtLeast(0L)) / 1000.0
        if (elapsed > 0) {
            tokens = (tokens + elapsed * refillPerSecond).coerceAtMost(capacity.toDouble())
            lastRefillMs = now
        }
    }
}

/**
 * 熔断器 —— 云情报链路的「断路器」。
 *
 * 连续 [failureThreshold] 次失败后开路 [openMs]；开路期间请求一律不放行
 * （降级本地判定，不静默放行）；冷却后进入半开，放行一次探测，成功则闭合、
 * 失败则重新开路。
 */
class CircuitBreaker(
    private val failureThreshold: Int = 3,
    private val openMs: Long = 30_000,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    enum class State { CLOSED, OPEN, HALF_OPEN }

    @Volatile
    var state: State = State.CLOSED
        private set

    private var failures: Int = 0
    private var openedAt: Long = 0
    private var halfOpenProbeInFlight: Boolean = false

    /** 本次调用是否放行（开路期 false；半开期只放行一个探测）。 */
    @Synchronized
    fun allow(): Boolean = when (state) {
        State.CLOSED -> true
        State.OPEN -> {
            if (clock() - openedAt >= openMs) {
                state = State.HALF_OPEN
                halfOpenProbeInFlight = true
                true
            } else {
                false
            }
        }
        State.HALF_OPEN -> {
            if (halfOpenProbeInFlight) {
                false
            } else {
                halfOpenProbeInFlight = true
                true
            }
        }
    }

    @Synchronized
    fun onSuccess() {
        failures = 0
        halfOpenProbeInFlight = false
        state = State.CLOSED
    }

    @Synchronized
    fun onFailure() {
        halfOpenProbeInFlight = false
        when (state) {
            State.HALF_OPEN -> {
                failures = 1
                state = State.OPEN
                openedAt = clock()
            }
            State.CLOSED -> {
                failures++
                if (failures >= failureThreshold) {
                    state = State.OPEN
                    openedAt = clock()
                }
            }
            State.OPEN -> Unit
        }
    }
}
