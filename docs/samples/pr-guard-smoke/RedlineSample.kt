package docs.samples.pr_guard_smoke

// ⚠ pr-guard 冒烟样本(故意踩四条红线,验证后即删除 —— 不参与编译)
// 本文件在 docs/ 下,不在任何 gradle source set,只用于验证 pr-guard 的
// diff 扫描会拦下以下四类新增行。

import com.kyant.backdrop.Backdrop

class RedlineSample {
    val channelUrl = "https://raw.githubusercontent.com/abyss-tool/somewhere/main/patches/index.json"

    fun render() {
        // R1 死点击族:AssistChip(onClick = {}) —— 空体点击
    }
}
