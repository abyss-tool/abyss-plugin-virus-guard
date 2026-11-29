plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.serialization")
    // Compose 编译器插件（与 Kotlin 插件同版本，根脚本统一声明）
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.abyss.plugin.virusguard"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.abyss.plugin.virusguard"
        minSdk = 26
        // targetSdk 钉 28：构建底座（PRoot/ptrace）依赖 W^X 宽松执行环境，
        // 与主壳同款红线（ADR-003）—— 升 target 属 breaking，另册评估。
        targetSdk = 28
        // 版本单一事实源 = 仓库根 plugin.json "version"（CI 门禁校验一致）；
        // 构建期由 gradle 从 plugin.json 读取，避免第三处手写漂移。
        val manifestJson = runCatching { file("../plugin.json").readText() }.getOrDefault("{}")
        val version = Regex("\"version\"\\s*:\\s*\"([^\"]+)\"")
            .find(manifestJson)?.groupValues?.getOrNull(1) ?: "0.1.0"
        versionName = version
        versionCode = 1
    }

    signingConfigs {
        create("release") {
            // N-APP-001 FR-004：独立 keystore 经 secrets 注入（与宿主签名
            // 分离；宿主安装走 SHA-256 + 发布者白名单校验）。材料缺失时
            // 降级为 unsigned 产物 —— 编译门禁照常，发布由 Release 门禁兜底。
            val storeFile = System.getenv("ABYSS_PLUGIN_KEYSTORE_FILE")
            if (storeFile != null) {
                this.storeFile = file(storeFile)
                // keystore 为 PKCS12(python cryptography 产,30 年自签)
                storeType = "PKCS12"
                storePassword = System.getenv("ABYSS_PLUGIN_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ABYSS_PLUGIN_KEY_ALIAS")
                keyPassword = System.getenv("ABYSS_PLUGIN_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (System.getenv("ABYSS_PLUGIN_KEYSTORE_FILE") != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    lint {
        disable += "ExpiredTargetSdkVersion"
    }
    // Gen-20 UI：Jetpack Compose（Material 3 + 自研 LiquidGlass，零第三方玻璃库）
    buildFeatures {
        compose = true
    }
}

dependencies {
    // 契约以镜像副本内置（唯一事实源 = 主仓 plugin-sdk，v0.2 AIDL 桥接入后
    // 改经发布工件）。依赖组与主仓同矩阵：
    //   serialization 1.9.0 —— 规则包 / 设置 / 扫描报告 JSON；
    //   eddsa 0.3.0 —— 纯 Java Ed25519（API 21+），补丁通道 minisign 验签
    //   与 CI 的 tools/minisign_py.py 同格式互验（N-SEC-001 端上闭环）；
    //   Compose BOM 2026.02.00 → compose 1.10.3 / material3 1.4.0，其余逐项钉死。
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("net.i2p.crypto:eddsa:0.3.0")

    val composeBom = platform("androidx.compose:compose-bom:2026.02.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.material3:material3")
    // 图标扩展集（Shield / Radar / GppGood / BugReport / Memory 等安全语义图标）
    implementation("androidx.compose.material:material-icons-extended:1.7.8")
    debugImplementation("androidx.compose.ui:ui-tooling")

    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    testImplementation(kotlin("test"))
}

// Kotlin 2.3 起 jvmTarget 必须走 compilerOptions DSL（kotlinOptions 已禁用）
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
