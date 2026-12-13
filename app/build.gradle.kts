plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.serialization")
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

    // 跨 APK AIDL 双向桥（N-PLG-002）：IAntivirusBridge 契约与桥内核同包，
    // 宿主经 ACTION_PLUGIN 绑定消费判定内核（app 模块默认开 AIDL，显式钉住防回归）。
    buildFeatures {
        aidl = true
    }
}

dependencies {
    // 契约以镜像副本内置（唯一事实源 = 主仓 plugin-sdk，v0.2 AIDL 桥接入后
    // 改经发布工件）。数据层依赖与主仓同矩阵：
    //   serialization 1.9.0 —— 规则包 / 设置 / 扫描报告 JSON；
    //   eddsa 0.3.0 —— 纯 Java Ed25519（API 21+），补丁通道 minisign 验签
    //   与 CI 的 tools/minisign_py.py 同格式互验（N-SEC-001 端上闭环）。
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("net.i2p.crypto:eddsa:0.3.0")

    testImplementation(kotlin("test"))
}

// Kotlin 2.3 起 jvmTarget 必须走 compilerOptions DSL（kotlinOptions 已禁用）
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
