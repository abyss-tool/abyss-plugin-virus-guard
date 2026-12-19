package com.abyss.plugin.virusguard.engine

/**
 * Gen-20 规则集（纯数据）
 * ========================
 * 一切规则都是数据：内置种子由 [BuiltInRules] 提供，生产规则走补丁通道
 * （abyss-patch-v1）增量下发 —— 规则更新不等于代码更新，这是「领先一代」的
 * 工程含义：特征库日更，引擎月更。
 *
 * 术语：
 *  - blocklist  = 确定恶意（命中即 MALICIOUS 级证据）；
 *  - watchlist  = 观察名单（命中抬升风险分，不单独定性）；
 *  - token 规则 = 通配特征（正则），命中即归因到家族；
 *  - 权限组合   = Android 权限的危险组合（银行木马三件套等）；
 *  - 行为序列   = 行为原语的滥用序列（短信拦截 + 自动转发等）；
 *  - 品牌画像   = 仿冒检测的「品牌 → 合法域名 / 官方包名」映射；
 *  - 家族画像   = 多态谱系归因的模板（模糊哈希 + token 重合度比对）。
 */
data class TokenRule(
    val pattern: Regex,
    val family: String,
    val weight: Double = 1.0,
)

data class PermissionCombo(
    val name: String,
    /** 任一命中即满足（空 = 不约束）；allOf 必须全部命中。 */
    val anyOf: List<String>,
    val allOf: List<String>,
    val points: Int,
    val label: String,
)

data class BehaviorSequence(
    val name: String,
    /** 必须全部出现的行为原语。 */
    val flags: Set<BehaviorFlag>,
    val points: Int,
    val family: String,
)

data class BrandProfile(
    val name: String,
    val tokens: List<String>,
    val ownedDomains: List<String>,
    val ownedPackages: List<String>,
)

data class FamilyProfile(
    val family: String,
    /** 谱系模板：领域词 + 权限 + 行为原语组成的特征串（比对时同样做 token 化）。 */
    val templates: List<String>,
)

data class DetonationRule(
    val name: String,
    val requires: Set<BehaviorFlag>,
    val requiresAnyPermission: List<String>,
    val requiresAllPermissions: List<String>,
    val points: Int,
    val family: String?,
    val trace: String,
)

/**
 * 内容特征种子 —— 打「改包名 / 改名 / 重签名」克隆体的规则单元。
 *
 * 两种用法：
 *  - **恶意家族种子**：`legitSignerCertSha256 = null`，内容条目集合与样本高度
 *    重合即定性归因到 [family]；
 *  - **正版重打包种子**：`legitSignerCertSha256` 填正版发布者证书指纹 ——
 *    内容与正版一致但签名不是正版 → 判定「重打包克隆」（这比纯签名链路强：
 *    它比的是内容像不像正版，而不是签名是不是正版）。
 *
 * @param contentDigest 内容摘要（[ContentProfile.contentDigest]）；精确命中即定性，
 *                      规则包里放这个稳定值而不是整包哈希。
 * @param contentEntryHashes 条目哈希集合（DEX ∪ 资产）—— 相似度的分子来源。
 * @param minSharedEntries 最小共享条目数：低于此值视为巧合（公共库 / 开源框架）。
 * @param minSimilarity 最小相似度（共享 ÷ 种子规模，%）：达到才定性。
 */
data class ContentSeed(
    val family: String,
    val contentDigest: String? = null,
    val contentEntryHashes: Set<String> = emptySet(),
    val componentClasses: Set<String> = emptySet(),
    /** 非空 = 正版重打包种子（内容像正版但签名不是正版 → 重打包克隆）。 */
    val legitSignerCertSha256: String? = null,
    val minSharedEntries: Int = 3,
    val minSimilarity: Int = 45,
)

data class ShieldRules(
    val packageNameBlocklist: Set<String> = emptySet(),
    val packageNameWatchlist: Set<String> = emptySet(),
    val hashBlocklist: Set<String> = emptySet(),
    /** 哈希 → 家族归因（可选；黑名单命中时用于谱系归因展示）。 */
    val hashFamilies: Map<String, String> = emptyMap(),
    val certBlocklist: Set<String> = emptySet(),
    val certTrustlist: Set<String> = emptySet(),
    val trustedInstallers: Set<String> = emptySet(),
    val tokenRules: List<TokenRule> = emptyList(),
    val permissionCombos: List<PermissionCombo> = emptyList(),
    val behaviorSequences: List<BehaviorSequence> = emptyList(),
    val detonationRules: List<DetonationRule> = emptyList(),
    val suspiciousTlds: Set<String> = emptySet(),
    val brandProfiles: List<BrandProfile> = emptyList(),
    val familyProfiles: List<FamilyProfile> = emptyList(),
    val obfuscatorMarkers: List<String> = emptyList(),
    /** 内容特征种子（打重打包 / 重签名克隆体；见 [ContentSeed]）。 */
    val contentSeeds: List<ContentSeed> = emptyList(),
) {
    companion object {
        val EMPTY = ShieldRules()

        /** 内置种子规则（演示级规模；生产规则走补丁通道）。 */
        fun builtin(): ShieldRules = BuiltInRules.RULES
    }
}

/**
 * 内置种子规则
 * -------------
 * 规模刻意保持「可审计」：几十条而不是几十万条 —— 真实的 ClamAV 级库体量
 * 走补丁通道下发，这里只固化「最高价值、最稳定」的家族特征。
 * 所有哈希 / 证书指纹均为 64 位 hex 占位种子，不代表任何真实样本。
 */
object BuiltInRules {
    private const val P = "android.permission."

    private fun ignoreCase(pattern: String) = Regex(pattern, RegexOption.IGNORE_CASE)

    val RULES: ShieldRules = ShieldRules(
        packageNameBlocklist = setOf(
            "com.bank.update.*",
            "com.sys.helper.device",
            "com.finance.wallet.sync",
            "com.game.mod.unlock.*",
            "com.cleaner.master.pro",
            "com.tool.cleaner.booster",
            "com.photo.editor.free.vip",
        ),
        packageNameWatchlist = setOf(
            "com.live.wallpaper.hd4k",
            "com.weather.free.*",
            "com.flashlight.pro.*",
            "com.file.manager.pro.*",
        ),
        hashBlocklist = setOf(
            "3f7a1c9e2b8d4f60a1c5e7b9d2f4a6c8e0b1d3f5a7c9e1b3d5f7a9c1e3b5d7f",
            "9d2b4f6a8c0e1a3c5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e",
        ),
        hashFamilies = mapOf(
            "3f7a1c9e2b8d4f60a1c5e7b9d2f4a6c8e0b1d3f5a7c9e1b3d5f7a9c1e3b5d7f" to "banking-trojan",
        ),
        certBlocklist = setOf(
            "c1a2b3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a",
        ),
        certTrustlist = setOf(
            // 系统平台签名（占位：真实值由补丁通道按 ROM 下发）
            "e8f2a9c3b1d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e",
        ),
        trustedInstallers = setOf(
            "com.android.vending",
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "org.fdroid.fdroid",
        ),
        tokenRules = listOf(
            TokenRule(ignoreCase("""bank.*(update|svc|verify)|(update|svc|verify).*bank"""), "banking-trojan"),
            TokenRule(ignoreCase("""mod\.unlock|crack|keygen|\bpatch(ed)?\b|repack"""), "repack-crack"),
            TokenRule(ignoreCase("""free.*vip|vip.*free|unlock.*premium|premium.*free"""), "adware"),
            TokenRule(ignoreCase("""(tracker|spy|monitor).*(wife|husband|girlfriend|boyfriend|stealth)"""), "spyware"),
            TokenRule(ignoreCase("""(lock|encrypt).*(file|screen|device)|\b(crypt|locker)\b"""), "ransomware"),
            TokenRule(ignoreCase("""(verify|login|signin|account).*(free|gift|bonus|win)|(win|prize).*(claim|now)"""), "phishing"),
            TokenRule(ignoreCase("""\.(top|xyz|icu|click|zip|work|loan|win|bid)\b"""), "phishing"),
        ),
        permissionCombos = listOf(
            PermissionCombo(
                "sms-a11y",
                anyOf = listOf(P + "SEND_SMS", P + "READ_SMS", P + "RECEIVE_SMS"),
                allOf = listOf(P + "BIND_ACCESSIBILITY_SERVICE"),
                points = 85,
                label = "短信 + 无障碍（银行木马经典组合）",
            ),
            PermissionCombo(
                "overlay-a11y",
                anyOf = listOf(P + "SYSTEM_ALERT_WINDOW"),
                allOf = listOf(P + "BIND_ACCESSIBILITY_SERVICE"),
                points = 80,
                label = "悬浮窗 + 无障碍（点击劫持）",
            ),
            PermissionCombo(
                "overlay-admin",
                anyOf = listOf(P + "SYSTEM_ALERT_WINDOW"),
                allOf = listOf(P + "BIND_DEVICE_ADMIN"),
                points = 75,
                label = "悬浮窗 + 设备管理器（勒索特征）",
            ),
            PermissionCombo(
                "sms-admin",
                anyOf = listOf(P + "SEND_SMS", P + "RECEIVE_SMS"),
                allOf = listOf(P + "BIND_DEVICE_ADMIN"),
                points = 70,
                label = "短信 + 设备管理器",
            ),
            PermissionCombo(
                "admin-uninstall",
                anyOf = listOf(P + "REQUEST_DELETE_PACKAGES"),
                allOf = listOf(P + "BIND_DEVICE_ADMIN"),
                points = 55,
                label = "设备管理器 + 静默卸载",
            ),
            PermissionCombo(
                "contacts-sms",
                anyOf = listOf(P + "SEND_SMS"),
                allOf = listOf(P + "READ_CONTACTS"),
                points = 45,
                label = "通讯录读取 + 短信发送",
            ),
            PermissionCombo(
                "installer-parasite",
                anyOf = listOf(P + "REQUEST_INSTALL_PACKAGES"),
                allOf = listOf(P + "QUERY_ALL_PACKAGES"),
                points = 40,
                label = "侧载安装器 + 全量应用枚举",
            ),
            PermissionCombo(
                "a11y",
                anyOf = emptyList(),
                allOf = listOf(P + "BIND_ACCESSIBILITY_SERVICE"),
                points = 30,
                label = "绑定无障碍服务（敏感能力）",
            ),
            PermissionCombo(
                "capture-mic-cam",
                anyOf = emptyList(),
                allOf = listOf(P + "RECORD_AUDIO", P + "CAMERA"),
                points = 30,
                label = "摄像头 + 麦克风同时采集",
            ),
            PermissionCombo(
                "sms-send",
                anyOf = emptyList(),
                allOf = listOf(P + "SEND_SMS"),
                points = 20,
                label = "短信发送权限",
            ),
        ),
        behaviorSequences = listOf(
            BehaviorSequence("sms-intercept-forward", setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.ACCESSIBILITY_ABUSE), 85, "banking-trojan"),
            BehaviorSequence("tapjacking", setOf(BehaviorFlag.OVERLAY_ABUSE, BehaviorFlag.ACCESSIBILITY_ABUSE), 75, "banking-trojan"),
            BehaviorSequence("ransom-lock", setOf(BehaviorFlag.DEVICE_ADMIN_BIND, BehaviorFlag.SCREEN_LOCK_CAPTURE), 80, "ransomware"),
            BehaviorSequence("ransom-overlay", setOf(BehaviorFlag.OVERLAY_ABUSE, BehaviorFlag.DEVICE_ADMIN_BIND), 70, "ransomware"),
            BehaviorSequence("stealth-resident", setOf(BehaviorFlag.HIDDEN_ICON, BehaviorFlag.AUTO_START_CHAIN), 65, "spyware"),
            BehaviorSequence("contact-exfil", setOf(BehaviorFlag.CONTACT_HARVEST, BehaviorFlag.SMS_BURST), 70, "spyware"),
            BehaviorSequence("dropper-chain", setOf(BehaviorFlag.AUTO_START_CHAIN, BehaviorFlag.INSTALLER_PARASITE), 60, "dropper"),
            BehaviorSequence("clipboard-harvest", setOf(BehaviorFlag.CLIPBOARD_POLL, BehaviorFlag.ACCESSIBILITY_ABUSE), 60, "spyware"),
        ),
        detonationRules = listOf(
            DetonationRule(
                "det-ransom", setOf(BehaviorFlag.DEVICE_ADMIN_BIND, BehaviorFlag.SCREEN_LOCK_CAPTURE), emptyList(), emptyList(),
                75, "ransomware", "模拟引爆：设备管理器锁屏 + 全屏覆盖层 —— 勒索轨迹",
            ),
            DetonationRule(
                "det-ransom-overlay", setOf(BehaviorFlag.OVERLAY_ABUSE, BehaviorFlag.DEVICE_ADMIN_BIND), emptyList(), emptyList(),
                65, "ransomware", "模拟引爆：设备管理器 + 悬浮窗叠加 —— 疑似勒索锁屏",
            ),
            DetonationRule(
                "det-bank-sms", setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.ACCESSIBILITY_ABUSE), emptyList(), emptyList(),
                80, "banking-trojan", "模拟引爆：短信拦截 + 无障碍自动操作 —— 银行木马轨迹",
            ),
            DetonationRule(
                "det-tapjack", setOf(BehaviorFlag.OVERLAY_ABUSE, BehaviorFlag.ACCESSIBILITY_ABUSE), emptyList(), emptyList(),
                65, "banking-trojan", "模拟引爆：悬浮层覆盖 + 无障碍点击注入 —— 点击劫持轨迹",
            ),
            DetonationRule(
                "det-stealth", setOf(BehaviorFlag.HIDDEN_ICON, BehaviorFlag.AUTO_START_CHAIN), emptyList(), emptyList(),
                60, "spyware", "模拟引爆：隐藏图标 + 自启链 —— 隐蔽驻留轨迹",
            ),
            DetonationRule(
                "det-contact", setOf(BehaviorFlag.CONTACT_HARVEST), listOf(P + "SEND_SMS", P + "READ_SMS"), emptyList(),
                60, "spyware", "模拟引爆：通讯录采集 + 短信通道外发",
            ),
            DetonationRule(
                "det-dropper", setOf(BehaviorFlag.INSTALLER_PARASITE, BehaviorFlag.AUTO_START_CHAIN), emptyList(), emptyList(),
                55, "dropper", "模拟引爆：自启链 + 静默侧载安装器 —— dropper 轨迹",
            ),
            DetonationRule(
                "det-clipboard", setOf(BehaviorFlag.CLIPBOARD_POLL), emptyList(), emptyList(),
                50, "spyware", "模拟引爆：剪贴板轮询 —— 助记词 / 密码窃取轨迹",
            ),
            DetonationRule(
                "det-perm-sms-a11y", emptySet(), emptyList(),
                listOf(P + "SEND_SMS", P + "BIND_ACCESSIBILITY_SERVICE"),
                50, "banking-trojan", "模拟引爆：短信权限 + 无障碍绑定 —— 静态推断的银行木马能力面",
            ),
            DetonationRule(
                "det-perm-overlay-a11y", emptySet(), emptyList(),
                listOf(P + "SYSTEM_ALERT_WINDOW", P + "BIND_ACCESSIBILITY_SERVICE"),
                45, "banking-trojan", "模拟引爆：悬浮窗 + 无障碍绑定 —— 静态推断的点击劫持能力面",
            ),
            DetonationRule(
                "det-perm-capture", emptySet(), emptyList(),
                listOf(P + "RECORD_AUDIO", P + "CAMERA"),
                25, "spyware", "模拟引爆：摄像头 + 麦克风同时申请 —— 静态推断的采集能力面",
            ),
        ),
        suspiciousTlds = setOf("top", "xyz", "icu", "click", "zip", "work", "loan", "win", "bid", "stream", "gq", "tk", "ml", "ga", "cf"),
        brandProfiles = listOf(
            BrandProfile("whatsapp", listOf("whatsapp"), listOf("whatsapp.com", "wa.me"), listOf("com.whatsapp", "com.whatsapp.w4b")),
            BrandProfile("wechat", listOf("wechat", "weixin"), listOf("qq.com", "wechat.com"), listOf("com.tencent.mm")),
            BrandProfile("alipay", listOf("alipay"), listOf("alipay.com"), listOf("com.eg.android.AlipayGphone")),
            BrandProfile("taobao", listOf("taobao"), listOf("taobao.com", "tmall.com"), listOf("com.taobao.taobao")),
            BrandProfile("paypal", listOf("paypal"), listOf("paypal.com"), listOf("com.paypal.android.p2pmobile")),
            BrandProfile("google", listOf("google", "gmail"), listOf("google.com", "gmail.com", "youtube.com"), listOf("com.google.android.gms", "com.google.android.youtube", "com.google.android.gm")),
            BrandProfile("icbc", listOf("icbc"), listOf("icbc.com.cn"), listOf("com.icbc")),
            BrandProfile("cmb", listOf("cmbchina"), listOf("cmbchina.com"), listOf("com.cmbchina.ccd.plugo.nlm")),
            BrandProfile("binance", listOf("binance"), listOf("binance.com"), listOf("com.binance.dev")),
        ),
        familyProfiles = listOf(
            FamilyProfile(
                "banking-trojan",
                listOf(
                    "apk bank wallet update verify login send_sms receive_sms bind_accessibility_service system_alert_window sms_burst accessibility_abuse overlay_abuse device_admin_bind",
                    "apk financial sms accessibility overlay banking trojan intercept forward verify",
                ),
            ),
            FamilyProfile(
                "repack-crack",
                listOf("apk mod crack patch unlock free vip keygen premium repack ads adsdk"),
            ),
            FamilyProfile(
                "spyware",
                listOf(
                    "apk tracker spy monitor stealth record_audio camera access_fine_location read_contacts clipboard_poll contact_harvest hidden_icon",
                    "apk wife husband girlfriend boyfriend track location record mic",
                ),
            ),
            FamilyProfile(
                "adware",
                listOf("apk cleaner booster battery wallpaper ads adware system_alert_window auto_start_chain installer_parasite"),
            ),
            FamilyProfile(
                "ransomware",
                listOf(
                    "apk lock encrypt crypt locker device_admin_bind screen_lock_capture overlay_abuse bind_device_admin ransom",
                    "apk ransom lock encrypt file screen device crypt locker",
                ),
            ),
            FamilyProfile(
                "phishing",
                listOf("url login verify secure account update confirm wallet bank signin phishing brand"),
            ),
            FamilyProfile(
                "dropper",
                listOf("apk installer download sideload install_packages installer_parasite auto_start_chain dropper"),
            ),
        ),
        obfuscatorMarkers = listOf("apkprotect", "bangcle", "ijiami", "libjiagu", "legu", "libDexHelper", "xor"),
        contentSeeds = listOf(
            // 恶意家族内容种子：改包名 / 改名 / 重签名都不改变 DEX 与资产条目本身。
            ContentSeed(
                family = "banking-trojan",
                contentEntryHashes = setOf(
                    "23d54cd8ccaf51f0b4b1ddec0448f07195fb71a145838da38fd237ec9dc347dd",
                    "0c137ff7ca92a574eeb593cdac421270bc4fe0dc319270850105ea1b9fbf55a1",
                    "6230939cf39973f21bc4d650203da5371ee064e818876baf260c016074f6a20b",
                    "7ea190313fcf3c6cb0e6d15b1a65b447a99dcc8cb57bc04d00dff1643243e21b",
                ),
                componentClasses = setOf(
                    "com.bank.update.svc.MainActivity",
                    "com.bank.update.svc.SmsRelayService",
                    "com.bank.update.svc.A11yService",
                ),
                minSharedEntries = 3,
                minSimilarity = 45,
            ),
            // 正版重打包种子：内容与正版一致但签名不是官方发布者 = 重打包克隆
            //（纯签名链路做不到这一步 —— 它比的是内容像不像，不是签名是不是）。
            ContentSeed(
                family = "repackaged:whatsapp",
                contentEntryHashes = setOf(
                    "2dba89e724995cbe599371162c088ec3ebfa9ef6cb5e8af83bd5edde0518cd57",
                    "dc09a74eab9cb1ec8008adc2f914ed38acfc786fccc0f0dcf5aad8ca7fbdde7c",
                    "0b9a45cf34e90035c9497f605656872b3c071cbede41db605f2b3a6d9e8b0afa",
                    "91c28af9ec8411a19cd833b59a3bbad80d400d9c64592f09aaca2df49349e974",
                ),
                componentClasses = setOf(
                    "com.whatsapp.HomeActivity",
                    "com.whatsapp.ContactPickerActivity",
                ),
                legitSignerCertSha256 = "dea5eed9d924e60c5ec56ff1246cc1de19e0de1aeb54880c7a383a5dc371fb54",
                minSharedEntries = 3,
                minSimilarity = 45,
            ),
        ),
    )
}
