package com.abyss.plugin.virusguard.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview
import com.abyss.plugin.virusguard.ui.theme.ShieldTheme

/** 应用根布局预览（带系统栏，便于核对 edge-to-edge insets）。 */
@Preview(showBackground = true, showSystemUi = true)
@Composable
fun ShieldAppPreview() {
    ShieldTheme {
        ShieldApp()
    }
}
