// 根构建脚本：插件版本插件声明（版本号走 AppInfo 同款单一事实源 ——
// plugin.json "version"，构建脚本经 CI 门禁校验三处一致）。
plugins {
    id("com.android.application") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.3.21" apply false
    // 规则包 / 设置 / 扫描报告的 JSON 序列化（与主仓同矩阵：serialization 1.9.0）
    id("org.jetbrains.kotlin.plugin.serialization") version "2.3.21" apply false
    // Gen-20 UI 底座：Compose 编译器插件（Kotlin 2.x 起随 Kotlin 编译器同版本
    // 发布，版本必须与 kotlin.android 完全一致 —— 勿单独升降）。
    id("org.jetbrains.kotlin.plugin.compose") version "2.3.21" apply false
}
