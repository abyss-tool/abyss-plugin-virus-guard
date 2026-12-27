<div align="center">

# 🦠 病毒拦截

### 安装事件拦截 · Gen-20 十引擎 ∥ 特征库并联裁决 · Material 3 拦截页与应急悬浮窗 · 锁机自救 · 独立 Shizuku 授权

[![Plugin CI](https://github.com/abyss-tool/abyss-plugin-virus-guard/actions/workflows/plugin-ci.yml/badge.svg?branch=main)](https://github.com/abyss-tool/abyss-plugin-virus-guard/actions/workflows/plugin-ci.yml)
![Version](https://img.shields.io/badge/version-0.2.0-7EC8FF)
![Category](https://img.shields.io/badge/分类-系统工具-4FD8EB)
![Status](https://img.shields.io/badge/状态-统一实现-1A222D)

</div>

---

> 深渊工具（[abyss-tool/Abyss-Tools](https://github.com/abyss-tool/Abyss-Tools)）的**引擎级大插件** —— 在手机上拦截安装事件、扫描已装应用、处置威胁。
> **v0.2.0 起为统一实现**：主仓内置的「深渊护盾」（连击音量键应急面板 / 自保护哨兵 / 深度扫描 / 签名库管线）与原「病毒拦截」插件（Gen-20 十引擎 / 规则包 / 白名单账本 / 跨 APK 桥）合并为本插件，能力取并集；主仓不再保留第二份实现。

## 为什么是插件？

病毒拦截是**自带完整引擎**的能力：特征库（随规则包日更，本体可达百 MB 级）+ 云查询调度 + 实时拦截守护 —— 这是 v0.8.0 大内置化后「只有引擎级能力才插件化」分界线的三个代表之一（另两个：应用构建器 / 虚拟机）。

## 统一裁决（「不削弱对抗能力」的落点）

```
安装事件 / 全盘扫描 / 应急面板
        │  APK 采集层：SHA-256 · 签名证书 · 权限清单 · DEX/原生库/熵值/伪装/内嵌 URL
        │               · 运行态信号（无障碍已启用 / 设备管理器已激活 / 隐藏图标）
        ├─► Gen-20 十引擎（哈希 / 签名特征 / 启发式 / 熵值 / 模糊哈希谱系 / 行为 / 模拟引爆 / 网络信誉 / 云情报 / RiskNet-20 ML）
        │        → 置信度加权融合 → fail-closed 裁决
        └─► 宿主管线（哈希白名单 → 持久化哈希黑名单 → 版本化特征库 + 新鲜度 + 差量链 → 本地规则 → VirusTotal 云查）
                 │
                 ▼  合并：任一侧 MALICIOUS 即定性（宿主证据 = 决定性引擎，不被稀释）
                    SUSPICIOUS 取更严；证书 / 哈希白名单高于一切 → 档位策略 → 处置
```

## 插件信息

| 字段 | 值 |
| --- | --- |
| 插件 ID | `abyss-plugin-virus-guard` |
| 分类 | 系统工具（system） |
| 版本 | v0.2.0（统一实现） |
| 最低宿主 | App v0.8.0 / HOST_API **v2**（fail-closed） |
| 提供 | `antivirus-engine-v1` 能力（自 v0.2.0） |
| 仓库 | [abyss-tool/abyss-plugin-virus-guard](https://github.com/abyss-tool/abyss-plugin-virus-guard) |
| 补丁通道 | [`patches/index.json`](patches/index.json) |

## 权限需求

- `INTERNET`（VirusTotal 云查询，默认关闭、只传哈希）
- `FOREGROUND_SERVICE`（守护 / 应急面板 / 跨进程守卫前台保活）
- `RECEIVE_BOOT_COMPLETED`（开机恢复监听与自愈登记）
- `SYSTEM_ALERT_WINDOW`（应急拦截面板：覆盖在病毒界面之上）
- `QUERY_ALL_PACKAGES`（全盘扫描枚举第三方应用）

## Shizuku 独立授权（重要）

处置动作（强制停止 / 停用 / 卸载 / 清数据）经 Shizuku 的 adb shell 上下文执行 ——
免 Shizuku 时降级为「只提示不处置」，拦截页与应急面板都会如实标注处置通道未就绪，
绝不谎报已处置。本插件为独立 APK，按 Shizuku per-app 授权机制需单独授权一次。

## Material 3 界面

- **拦截页**（`GuardActivity`，宿主经 `UI_ENTRIES` 打开）：概览 / 扫描 / 事件 / 设置 四个目的地，
  M3 `NavigationBar` + `AnimatedContent` 切换；防护状态主卡、`ListItem` + `Switch`、
  `SingleChoiceSegmentedButtonRow`（防护档位）、`FilterChip`、`Slider`、`ModalBottomSheet`
  （命中详情：引擎评分 / 理由链 / 处置）、`AlertDialog`（自动处置档与卸载二次确认）、`Snackbar`。
- **应急悬浮窗**（`GuardOverlayService`）：`TYPE_APPLICATION_OVERLAY` 系统级窗口内运行同一套
  Compose 主题，M3 `Surface` 对话语义 + `ListItem` 候选列表 + 判定徽章（色彩角色承载语义）。
- **主题**：Android 12+ 走 Material You 动态配色；其余设备回落到 Material Theme Builder 基线方案
  （种子 #6750A4 的 tonal palette 映射，`ui/theme/Color.kt`）；排版 / 形状按 M3 Type / Shape scale。
  判定语义不新增颜色：恶意 → error 角色，可疑 → tertiary，未知 → surfaceVariant/outline，安全 → primary。

## 跨 APK 双向桥（HOST_API v2 · `antivirus-engine-v1`）

双 APK 对抗形态的断点不在功能在接线 —— 插件 APK 装上去之后，宿主
主壳经 `ACTION_PLUGIN`（`com.abyss.tools.plugin.action.PLUGIN`）绑定
本插件的桥服务消费判定内核：

- **信任链**：服务 exported 但每个 AIDL 入口反查调用方签名（宿主发布者
  指纹 pin，fail-closed）；特权调用另需宿主 PluginBroker 签发的
  SessionGrant（nonce 一次性 / TTL ≤ 300s）。
- **双向死亡检测**：attach 后插件 linkToDeath 宿主 token —— 宿主进程
  死亡，桥接会话即刻回收；插件侧判定与审计不依赖宿主存活。
- **安装事件**：`InstallEventReceiver` 显式注册 `PACKAGE_ADDED` /
  `PACKAGE_REPLACED` / `BOOT_COMPLETED`（exported=false，保护广播仅系统
  可发）—— 收到事件即归一化 → 白名单硬短路 → Gen-20 判定 → 落盘留痕。
- **白名单硬短路**：签名证书 SHA-256 主键（改包名 / 改名 / 重签名蹭白
  全部失效），命中即高于档位与引擎一切结论；布尔入参不再是信任依据。
- **卸载可撤回**：默认档不存在任何自动卸载路径；显式开启「自动处置档」
  后，决定性证据 + 候选唯一 + 快照恢复码四条件齐备才可能 L2 卸载，
  卸载前必留 APK 快照与恢复码（24 小时冷却窗口内可撤回）。

## 路线图

- [x] v0.2 统一病毒拦截：Gen-20 ∥ 宿主管线并联裁决 + APK 深度采集 + Material 3 拦截页 / 应急悬浮窗 + 锁机自救 + 自保护 + Shizuku 处置
- [ ] v0.3 Shizuku 会话级安装拦截（`pm install-session` 监听，可回拦进行中的安装；现为广播级，只能提示）
- [ ] v0.4 特征库差量链在线更新（`SignaturePatchPlanner` 已就绪，接入补丁通道下载与验签）
- [ ] v0.5 隔离执行器（禁用组件 / 挂起用户）与撤回重装

详见 [ROADMAP.md](ROADMAP.md)。
