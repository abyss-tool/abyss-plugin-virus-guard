package com.abyss.plugin.virusguard.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import com.abyss.plugin.virusguard.ShieldGraph
import com.abyss.plugin.virusguard.ui.state.ShieldViewModel
import com.abyss.plugin.virusguard.ui.theme.ShieldTheme

/**
 * Gen-20 独立启动入口：edge-to-edge 沉浸式 + Compose 根布局。
 *
 * 系统栏透明由主题（Theme.AbyssVirusGuard）保证，insets 全部交给 Compose
 * 自行消费（顶栏 statusBars / 导航条 navigationBars），不依赖 View 层 fitsSystemWindows。
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ShieldGraph.init(applicationContext)
        enableEdgeToEdge()
        setContent {
            val viewModel: ShieldViewModel = viewModel(
                factory = ShieldViewModel.factory(ShieldGraph.repository, ShieldGraph.collector),
            )
            ShieldTheme {
                ShieldApp(actions = viewModel)
            }
        }
    }
}
