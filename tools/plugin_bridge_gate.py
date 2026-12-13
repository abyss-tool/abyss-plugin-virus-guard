#!/usr/bin/env python3
"""plugin_bridge_gate.py —— 双 APK 桥接静态门禁（N-PLG-002 / PLG-008 / FEAT-045 P0）。

「两个 APK 之间没有线」是本插件仓最高优先级的断点 —— 本门禁把补好的线
钉住，防止后续改动把它悄悄剪断（fail-closed，坏输入必须拒）：

  B1 AndroidManifest：exported service 携带 ACTION_PLUGIN intent-filter
     （宿主可发现可绑定 —— 剪掉 = 宿主再也绑不到插件）；
  B2 AndroidManifest：InstallEventReceiver 带 PACKAGE_ADDED 过滤 + exported=false
     （收得到事件且不可被第三方伪造喂料）；
  B3 PluginContract 镜像：HOST_API_VERSION == 2（契约漂移 = 编译期红线，
     SDK-001：镜像只随主仓升版）；
  B4 plugin.json：minHost == 2 且 provides 含 antivirus-engine-v1；
  B5 AIDL 契约：IAntivirusBridge 存在且四方法齐全
     （probe / analyze / attachHost / detach）；
  B6 信任链锚点：HostCallerTrust / GrantVerifier 源文件在位
     （签名 pin 与 nonce 一次性不可静默拆除）。

用法：
  python3 tools/plugin_bridge_gate.py             # 校验仓库事实源
  python3 tools/plugin_bridge_gate.py --self-test # 坏输入夹具必须全部被拒
"""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

MANIFEST_PATH = "app/src/main/AndroidManifest.xml"
CONTRACT_PATH = "app/src/main/kotlin/com/abyss/plugin/virusguard/PluginContract.kt"
AIDL_PATH = "app/src/main/aidl/com/abyss/plugin/virusguard/bridge/IAntivirusBridge.aidl"
PLUGIN_JSON_PATH = "plugin.json"

ACTION_PLUGIN = "com.abyss.tools.plugin.action.PLUGIN"
ACTION_PACKAGE_ADDED = "android.intent.action.PACKAGE_ADDED"
CAPABILITY_ANTIVIRUS = "antivirus-engine-v1"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

AIDL_METHODS = ("probe", "analyze", "attachHost", "detach")
TRUST_ANCHORS = (
    "app/src/main/kotlin/com/abyss/plugin/virusguard/bridge/HostCallerTrust.kt",
    "app/src/main/kotlin/com/abyss/plugin/virusguard/bridge/GrantVerifier.kt",
)


def check_bridge(
    manifest_text: str | None,
    contract_text: str | None,
    plugin_json: dict | None,
    aidl_text: str | None,
    anchors: list[str],
) -> list[str]:
    """返回错误列表（空 = 通过）。入参 None = 对应文件缺失（直接红）。"""
    errors: list[str] = []

    # ── B1/B2：manifest 结构（XML 解析，杜绝字符串包含式误判）──────────
    if manifest_text is None:
        errors.append("B1: 缺少 AndroidManifest.xml")
    else:
        try:
            root = ET.fromstring(manifest_text)
        except ET.ParseError as e:
            errors.append(f"B1: AndroidManifest.xml 非法 XML → {e}")
            root = None
        if root is not None:
            app = root.find("application")
            if app is None:
                errors.append("B1: manifest 缺 <application>")
            else:
                actions_of = lambda comp: [  # noqa: E731
                    a.get(f"{ANDROID_NS}name")
                    for filt in comp.findall("intent-filter")
                    for a in filt.findall("action")
                ]
                services = app.findall("service")
                bridge = [
                    s for s in services
                    if ACTION_PLUGIN in actions_of(s)
                ]
                if not bridge:
                    errors.append(f"B1: 无服务声明 ACTION_PLUGIN intent-filter（{ACTION_PLUGIN}）—— 宿主无法绑定插件")
                for s in bridge:
                    if s.get(f"{ANDROID_NS}exported") != "true":
                        errors.append("B1: 桥服务必须 exported=true（跨 APK 绑定；调用方信任由 AIDL 入口签名反查承载）")
                receivers = app.findall("receiver")
                inst = [
                    r for r in receivers
                    if (r.get(f"{ANDROID_NS}name") or "").endswith("InstallEventReceiver")
                ]
                if not inst:
                    errors.append("B2: 缺少 InstallEventReceiver")
                for r in inst:
                    if r.get(f"{ANDROID_NS}exported") != "false":
                        errors.append("B2: InstallEventReceiver 必须 exported=false（保护广播仅系统可发，第三方不得伪造事件）")
                    if ACTION_PACKAGE_ADDED not in actions_of(r):
                        errors.append(f"B2: InstallEventReceiver 缺 {ACTION_PACKAGE_ADDED} intent-filter —— 插件收不到安装事件（装上去即聋）")

    # ── B3：HOST_API_VERSION 钉扎 ───────────────────────────────────────
    if contract_text is None:
        errors.append("B3: 缺少 PluginContract.kt（镜像）")
    else:
        m = re.search(r"HOST_API_VERSION\s*:\s*Int\s*=\s*(\d+)", contract_text)
        if m is None:
            errors.append("B3: PluginContract.kt 未声明 HOST_API_VERSION（镜像漂移）")
        elif int(m.group(1)) != 2:
            errors.append(f"B3: HOST_API_VERSION 应为 2（主仓已升 v2）→ 实际 {m.group(1)}（SDK-001：镜像只随主仓升版，回退即红）")

    # ── B4：plugin.json 桥接声明 ─────────────────────────────────────────
    if plugin_json is None:
        errors.append("B4: 缺少 plugin.json")
    else:
        if plugin_json.get("minHost") != 2:
            errors.append(f"B4: plugin.json.minHost 应为 2（v2 桥接入后旧宿主 fail-closed）→ {plugin_json.get('minHost')!r}")
        provides = plugin_json.get("provides") or []
        caps = [p.get("capability") for p in provides if isinstance(p, dict)]
        if CAPABILITY_ANTIVIRUS not in caps:
            errors.append(f"B4: plugin.json.provides 应含 {CAPABILITY_ANTIVIRUS} —— 宿主 PluginBroker 按能力白名单发现本插件")
        if not re.match(r"^[a-z0-9-]+-v[0-9]+$", str(CAPABILITY_ANTIVIRUS)):
            errors.append("B4: 能力 id 形态非法（应 ^[a-z0-9-]+-v[0-9]+$）")

    # ── B5：AIDL 契约完整 ────────────────────────────────────────────────
    if aidl_text is None:
        errors.append("B5: 缺少 IAntivirusBridge.aidl（跨 APK 契约本体）")
    else:
        if "interface IAntivirusBridge" not in aidl_text:
            errors.append("B5: IAntivirusBridge.aidl 缺 interface 声明")
        for method in AIDL_METHODS:
            if not re.search(rf"\b{method}\s*\(", aidl_text):
                errors.append(f"B5: IAntivirusBridge 缺 {method} 方法（宿主侧消费面不全）")

    # ── B6：信任链锚点在位 ───────────────────────────────────────────────
    for anchor in TRUST_ANCHORS:
        if anchor not in anchors:
            errors.append(f"B6: 信任链锚点缺失 → {anchor}（签名 pin / grant 校验不可静默拆除）")

    return errors


def read_optional(path: str) -> str | None:
    p = Path(path)
    return p.read_text(encoding="utf-8") if p.exists() else None


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return run_self_test()
    errors = check_bridge(
        manifest_text=read_optional(MANIFEST_PATH),
        contract_text=read_optional(CONTRACT_PATH),
        plugin_json=(json.loads(Path(PLUGIN_JSON_PATH).read_text(encoding="utf-8"))
                     if Path(PLUGIN_JSON_PATH).exists() else None),
        aidl_text=read_optional(AIDL_PATH),
        anchors=[str(p) for p in Path("app/src/main/kotlin").rglob("*.kt")],
    )
    if errors:
        print(f"[plugin-bridge-gate] ✗ {len(errors)} 处桥接红线违规：", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("[plugin-bridge-gate] ✓ 双 APK 桥接门禁通过（service/receiver/契约 v2/能力声明/AIDL/信任锚 六项在位）")
    return 0


GOOD_MANIFEST = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <receiver android:name=".InstallEventReceiver" android:exported="false">
      <intent-filter><action android:name="{ACTION_PACKAGE_ADDED}" /></intent-filter>
    </receiver>
    <service android:name=".bridge.VirusGuardBridgeService" android:exported="true">
      <intent-filter><action android:name="{ACTION_PLUGIN}" /></intent-filter>
    </service>
  </application>
</manifest>
"""

GOOD_CONTRACT = "object PluginContract {\n    const val HOST_API_VERSION: Int = 2\n}"
GOOD_AIDL = (
    "package com.abyss.plugin.virusguard.bridge;\n"
    "interface IAntivirusBridge {\n"
    "    String probe();\n    String analyze(in String envelopeJson);\n"
    "    String attachHost(in IBinder hostToken, in String grantJson);\n"
    "    void detach(in String sessionId);\n}\n"
)
GOOD_JSON = {"minHost": 2, "provides": [{"capability": CAPABILITY_ANTIVIRUS, "since": "0.2.0", "stable": True}]}
GOOD_ANCHORS = list(TRUST_ANCHORS)


def run_self_test() -> int:
    """坏输入夹具：逐项注入缺陷，每一项都必须被 check_bridge 拒收。"""
    bad_cases: list[tuple[str, dict]] = [
        (
            "无 exported 桥服务（宿主绑不到）",
            dict(manifest_text=GOOD_MANIFEST.replace(
                '<service android:name=".bridge.VirusGuardBridgeService" android:exported="true">',
                '<service android:name=".bridge.VirusGuardBridgeService" android:exported="false">')),
        ),
        (
            "receiver 缺 PACKAGE_ADDED（装上去即聋）",
            dict(manifest_text=GOOD_MANIFEST.replace(
                f'<action android:name="{ACTION_PACKAGE_ADDED}" />', "")),
        ),
        (
            "receiver exported=true（第三方可伪造事件）",
            dict(manifest_text=GOOD_MANIFEST.replace(
                'android:name=".InstallEventReceiver" android:exported="false"',
                'android:name=".InstallEventReceiver" android:exported="true"')),
        ),
        ("契约回退 v1（镜像漂移）", dict(contract_text="object PluginContract {\n    const val HOST_API_VERSION: Int = 1\n}")),
        ("minHost 回退 1", dict(plugin_json=dict(GOOD_JSON, minHost=1))),
        ("provides 缺能力声明", dict(plugin_json=dict(GOOD_JSON, provides=[]))),
        ("AIDL 缺 attachHost（死亡检测被剪）", dict(aidl_text=GOOD_AIDL.replace("attachHost", "attachHostX"))),
        ("AIDL 整体缺失", dict(aidl_text=None)),
        ("manifest 非法 XML", dict(manifest_text="<manifest><application>")),
        ("信任锚缺失", dict(anchors=[])),
        ("manifest 缺失", dict(manifest_text=None)),
    ]
    failed = 0
    for name, overrides in bad_cases:
        args = dict(
            manifest_text=GOOD_MANIFEST,
            contract_text=GOOD_CONTRACT,
            plugin_json=dict(GOOD_JSON),
            aidl_text=GOOD_AIDL,
            anchors=list(GOOD_ANCHORS),
        )
        args.update(overrides)
        errors = check_bridge(**args)  # type: ignore[arg-type]
        if errors:
            print(f"[self-test] ✓ 已拒：{name}（{len(errors)} 处）")
        else:
            print(f"[self-test] ✗ 未拒：{name} —— 门禁放过了坏输入（空跑失灵）", file=sys.stderr)
            failed += 1
    # 好输入必须通过（防止门禁变成恒红）
    ok_errors = check_bridge(
        manifest_text=GOOD_MANIFEST,
        contract_text=GOOD_CONTRACT,
        plugin_json=dict(GOOD_JSON),
        aidl_text=GOOD_AIDL,
        anchors=list(GOOD_ANCHORS),
    )
    if ok_errors:
        print(f"[self-test] ✗ 好输入被误拒：{ok_errors}", file=sys.stderr)
        failed += 1
    else:
        print("[self-test] ✓ 好输入通过（门禁非恒红）")
    if failed:
        print(f"[plugin-bridge-gate] ✗ self-test {failed} 例失败", file=sys.stderr)
        return 1
    print(f"[plugin-bridge-gate] ✓ self-test {len(bad_cases)} 例坏输入全拒 + 好输入通过")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
