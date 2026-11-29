package com.abyss.plugin.virusguard.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview
import com.abyss.plugin.virusguard.ui.state.ShieldViewModel
import com.abyss.plugin.virusguard.ui.theme.ShieldTheme

/** 应用根布局预览（带系统栏，便于核对 edge-to-edge insets）。 */
@Preview(showBackground = true, showSystemUi = true)
@Composable
fun ShieldAppPreview() {
    val stores = com.abyss.plugin.virusguard.data.InMemoryStores()
    val repo = com.abyss.plugin.virusguard.data.ShieldRepository(stores, stores, stores, stores, stores)
    ShieldTheme {
        ShieldApp(actions = ShieldViewModel(repo, collector = null))
    }
}
