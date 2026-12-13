// 跨 APK AIDL 双向桥（N-PLG-002 / PLG-008 / FEAT-045）—— 宿主经宿主侧
// PluginBroker 签发 SessionGrant 后按本契约调用插件判定内核。
// 字符串载荷 = JSON 信封（kotlinx-serialization，未知字段忽略，前向兼容）：
//   probe()        → BridgeProbe JSON（只读探针，宿主 PluginHealthProbe 消费）
//   analyze(env)   → env = {grant, input}；返回 AnalyzeAck JSON（report 或错误码）
//   attachHost(t,g)→ 会话注册 + 宿主死亡监听（linkToDeath）；返回 AttachAck JSON
//   detach(id)     → 会话撤销（nonce 收缩 + 死亡监听解除）
package com.abyss.plugin.virusguard.bridge;

interface IAntivirusBridge {
    String probe();
    String analyze(in String envelopeJson);
    String attachHost(in IBinder hostToken, in String grantJson);
    void detach(in String sessionId);
}
