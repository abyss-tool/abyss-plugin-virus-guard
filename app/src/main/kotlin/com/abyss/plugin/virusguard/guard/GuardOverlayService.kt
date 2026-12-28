package com.abyss.plugin.virusguard.guard

import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.PixelFormat
import android.os.Bundle
import android.os.IBinder
import android.provider.Settings
import android.view.Gravity
import android.view.WindowManager
import android.widget.Toast
import androidx.compose.ui.platform.ComposeView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.lifecycle.setViewTreeViewModelStoreOwner
import androidx.savedstate.SavedStateRegistry
import androidx.savedstate.SavedStateRegistryController
import androidx.savedstate.SavedStateRegistryOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import com.abyss.plugin.virusguard.engine.ThreatVerdict
import com.abyss.plugin.virusguard.ui.overlay.Candidate
import com.abyss.plugin.virusguard.ui.overlay.OverlayPanel
import com.abyss.plugin.virusguard.ui.overlay.OverlayState
import com.abyss.plugin.virusguard.appearance.AppearanceClientHub
import com.abyss.plugin.virusguard.appearance.AbyssAppearanceTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 应急拦截面板（前台服务 + TYPE_APPLICATION_OVERLAY + **Material 3 Compose**）。
 *
 * 场景：病毒把屏幕包裹得无法划动时，用户连击音量键唤出本面板 —— 它覆盖在病毒界面之上
 * （系统级窗口，不受病毒前台界面遮挡）。面板列出最近安装的第三方应用（病毒通常是刚被装进
 * 来的），每个带 Gen-20 快速裁决与应急权限画像，可就地「强制停止」或「卸载并清理」。
 *
 * 处置指令经 Shizuku adb shell 通道执行；Shizuku 未就绪时如实提示并提供授权入口，绝不谎报
 * 已处置。用户点「取消」即关闭面板，不做任何处置（默认只提示不静默处置）。
 *
 * Compose 在 Service 窗口里运行需要视图树携带 Lifecycle / SavedState / ViewModelStore 三个
 * owner（Activity 里由框架自动提供），见 [OverlayWindowOwner]。
 */
class GuardOverlayService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val state = OverlayState()
    private lateinit var windowOwner: OverlayWindowOwner
    private var windowManager: WindowManager? = null
    private var view: ComposeView? = null

    override fun onCreate() {
        super.onCreate()
        GuardRuntime.init(this)
        GuardNotifier.ensureChannels(this)
        startForeground(GuardNotifier.ID_OVERLAY, GuardNotifier.overlay(this))

        if (!Settings.canDrawOverlays(this)) {
            toast("未授予「显示在其他应用上层」权限，无法唤出应急面板")
            stopSelf()
            return
        }
        showPanel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // 重复触发：刷新候选（不叠窗）
        if (view != null) loadCandidates()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        view?.let { v -> runCatching { windowManager?.removeView(v) } }
        view = null
        if (::windowOwner.isInitialized) windowOwner.destroy()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun showPanel() {
        val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        windowManager = wm
        windowOwner = OverlayWindowOwner()
        windowOwner.create()
        val compose = ComposeView(this).apply {
            setViewTreeLifecycleOwner(windowOwner)
            setViewTreeSavedStateRegistryOwner(windowOwner)
            setViewTreeViewModelStoreOwner(windowOwner)
            // N-APR-001：应急悬浮窗与拦截页同一快照（视觉一体）。
            AppearanceClientHub.shared.refresh(this@GuardOverlayService)
            setContent {
                AbyssAppearanceTheme(client = AppearanceClientHub.shared) {
                    OverlayPanel(
                        state = state,
                        onForceStop = { pkg -> act(pkg, GuardCommands.forceStop(pkg), "已强制停止 $pkg") },
                        onPurge = { pkg -> act(pkg, GuardCommands.purgeSequence(pkg), "已处置 $pkg") },
                        onForceStopAll = { forceStopAll() },
                        onAuthorize = {
                            openMain()
                            stopSelf()
                        },
                        onDismiss = { stopSelf() },
                    )
                }
            }
        }
        view = compose
        runCatching { wm.addView(compose, params()) }
            .onFailure {
                toast("应急面板添加窗口失败：${it.message}")
                stopSelf()
            }
        windowOwner.start()
        windowOwner.resume()
        loadCandidates()
    }

    private fun loadCandidates() {
        scope.launch {
            state.loading.value = true
            val list = withContext(Dispatchers.IO) {
                runCatching {
                    GuardRuntime.collector.thirdPartyPackages()
                        .take(CANDIDATE_LIMIT)
                        .map { c ->
                            val quick = runCatching { GuardRuntime.scanPackage(c.packageName, deep = false) }.getOrNull()
                            Candidate(
                                packageName = c.packageName,
                                appLabel = c.appLabel,
                                verdict = quick?.report?.verdict ?: ThreatVerdict.UNKNOWN,
                                score = quick?.report?.fusedScore ?: 0,
                                riskLabel = GuardRisk.levelLabel(c.risk.level),
                                whitelisted = c.packageName in GuardRuntime.settings.packageWhitelist,
                            )
                        }
                        .sortedWith(compareByDescending<Candidate> { it.verdict == ThreatVerdict.MALICIOUS }.thenByDescending { it.score })
                }.getOrDefault(emptyList())
            }
            state.candidates.value = list
            state.shizukuReady.value = GuardRuntime.runner.isReady()
            state.loading.value = false
        }
    }

    private fun forceStopAll() {
        val pkgs = state.candidates.value.map { it.packageName }
        if (pkgs.isEmpty()) {
            state.status.value = "暂无候选应用"
            return
        }
        scope.launch {
            state.busy.value = true
            var ok = 0
            for (pkg in pkgs) {
                val r = GuardRuntime.runner.exec(GuardCommands.forceStop(pkg)).getOrNull()
                if (r?.isSuccess == true) ok++
            }
            state.busy.value = false
            state.status.value = "已对 $ok / ${pkgs.size} 个应用下发强制停止"
        }
    }

    private fun act(pkg: String, command: String, okMessage: String) {
        if (pkg in GuardRuntime.settings.packageWhitelist) {
            state.status.value = "$pkg 在白名单中，已拒绝处置"
            return
        }
        scope.launch {
            state.busy.value = true
            val result = GuardRuntime.runner.exec(command)
            state.busy.value = false
            result.fold(
                onSuccess = { r ->
                    state.status.value = if (r.isSuccess) okMessage else "处置未成功：${(r.stderr.ifBlank { r.stdout }).trim().take(120).ifBlank { "系统返回非零退出码" }}"
                    if (r.isSuccess && command.startsWith("pm uninstall")) stopSelf()
                },
                onFailure = { state.status.value = "处置失败：${it.message}" },
            )
        }
    }

    private fun openMain() {
        runCatching {
            val launch = packageManager.getLaunchIntentForPackage(packageName) ?: return@runCatching
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            startActivity(launch)
        }
    }

    private fun params() = WindowManager.LayoutParams(
        WindowManager.LayoutParams.MATCH_PARENT,
        WindowManager.LayoutParams.MATCH_PARENT,
        WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
        WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
        PixelFormat.TRANSLUCENT,
    ).apply { gravity = Gravity.CENTER; softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING }

    private fun toast(message: String) {
        runCatching { Toast.makeText(this, message, Toast.LENGTH_SHORT).show() }
    }

    companion object {
        private const val CANDIDATE_LIMIT = 8

        /** 唤出应急面板（UI「应急」入口共用）。 */
        fun show(context: Context) {
            runCatching { context.startForegroundService(Intent(context, GuardOverlayService::class.java)) }
        }
    }
}

/**
 * Service 窗口的视图树 owner（Lifecycle + SavedStateRegistry + ViewModelStore 三合一）。
 * Compose 的重组器与 `remember` 依赖 `ViewTreeLifecycleOwner`；没有 Activity 时必须手动供给。
 */
class OverlayWindowOwner : LifecycleOwner, SavedStateRegistryOwner, ViewModelStoreOwner {

    private val registry = LifecycleRegistry(this)
    private val savedStateController = SavedStateRegistryController.create(this)
    private val store = ViewModelStore()

    override val lifecycle: Lifecycle get() = registry
    override val savedStateRegistry: SavedStateRegistry get() = savedStateController.savedStateRegistry
    override val viewModelStore: ViewModelStore get() = store

    fun create() {
        savedStateController.performRestore(Bundle())
        registry.currentState = Lifecycle.State.CREATED
    }

    fun start() {
        registry.currentState = Lifecycle.State.STARTED
    }

    fun resume() {
        registry.currentState = Lifecycle.State.RESUMED
    }

    fun destroy() {
        registry.currentState = Lifecycle.State.DESTROYED
        store.clear()
    }
}
