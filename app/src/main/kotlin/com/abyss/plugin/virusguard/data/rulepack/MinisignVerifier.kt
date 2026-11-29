package com.abyss.plugin.virusguard.data.rulepack

import java.util.Base64
import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.EdDSAPublicKey
import net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable
import net.i2p.crypto.eddsa.spec.EdDSAPublicKeySpec

/**
 * minisign 兼容验签（端上闭环）—— 与 CI `tools/minisign_py.py` / 主仓 Kotlin
 * `MinisignVerifier` 同格式，三处同步。
 *
 * 格式契约（minisign 0.11）：
 * ```
 * untrusted comment: <comment>
 * base64( sig_blob )      sig_blob   = "Ed" || keynum(8) || sig(64)        共 74 字节
 * trusted comment: <comment>
 * base64( global_blob )   global_blob = "Ed" || keynum(8) || sig(sig_blob || trusted_comment)  共 74 字节
 * ```
 * 公钥文本：`base64( "Ed" || keynum(8) || pub(32) )`，共 42 字节。
 *
 * 纪律（N-SEC-001）：验签是 fail-closed 入口 —— 任何解析 / 格式 / 签名错误
 * 一律 false，不区分原因给攻击者提供预言机；本实现比 CI 版多验一层
 * **global signature**（防「签名搬运」：把合法签名配到另一段 trusted comment 上）。
 */
private class ParsedKey(val keyId: ByteArray, val publicKey: EdDSAPublicKey)

class MinisignVerifier(trustedPublicKeyText: String) {

    private val key: ParsedKey = runCatching { parsePublicKey(trustedPublicKeyText) }.getOrElse { error ->
        throw IllegalArgumentException("受信公钥非法：${error.message}", error)
    }

    /** 对消息原文做 detached 验签（含 keynum 配对 + global signature 校验）。 */
    fun verify(signatureText: String, message: ByteArray): Boolean {
        val lines = signatureText.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val nonComment = lines.filter { !it.startsWith("untrusted comment:", true) && !it.startsWith("trusted comment:", true) }
        val sigLine = nonComment.getOrNull(0) ?: return false
        val globalLine = nonComment.getOrNull(1) ?: return false
        // global signature 的载荷用的是「trusted comment: 」前缀之后的评论文本（与 minisign CLI 一致）
        val trustedComment = lines.firstOrNull { it.startsWith("trusted comment:", true) }
            ?.removePrefix("trusted comment:")?.trimStart() ?: return false
        val sigBlob = runCatching { Base64.getDecoder().decode(sigLine) }.getOrNull() ?: return false
        if (sigBlob.size != SIG_BLOB_LEN || !sigBlob.copyOfRange(0, 2).contentEquals(MAGIC)) return false
        if (!sigBlob.copyOfRange(2, 10).contentEquals(key.keyId)) return false
        val signature = sigBlob.copyOfRange(10, 74)
        if (!verifyEd25519(message, signature)) return false

        // global signature：sig_blob || trusted_comment → 防「签名搬运」
        val globalBlob = runCatching { Base64.getDecoder().decode(globalLine) }.getOrNull() ?: return false
        if (globalBlob.size != SIG_BLOB_LEN || !globalBlob.copyOfRange(0, 2).contentEquals(MAGIC)) return false
        if (!globalBlob.copyOfRange(2, 10).contentEquals(key.keyId)) return false
        val globalPayload = sigBlob + trustedComment.toByteArray(Charsets.UTF_8)
        return verifyEd25519(globalPayload, globalBlob.copyOfRange(10, 74))
    }

    private fun verifyEd25519(message: ByteArray, signature: ByteArray): Boolean = runCatching {
        EdDSAEngine().apply { initVerify(key.publicKey) }.verifyOneShot(message, signature)
    }.getOrDefault(false)

    companion object {
        private val MAGIC = byteArrayOf(0x45, 0x64) // "Ed"
        private const val KEY_BLOB_LEN = 42
        private const val SIG_BLOB_LEN = 74

        private fun parsePublicKey(text: String): ParsedKey {
            for (line in text.lines()) {
                val l = line.trim()
                if (l.isEmpty() || l.startsWith("untrusted comment:", true)) continue
                val blob = Base64.getDecoder().decode(l)
                require(blob.size == KEY_BLOB_LEN && blob.copyOfRange(0, 2).contentEquals(MAGIC)) { "公钥 blob 长度 / magic 非法" }
                val keyId = blob.copyOfRange(2, 10)
                val pub = blob.copyOfRange(10, 42)
                val spec = EdDSAPublicKeySpec(pub, EdDSANamedCurveTable.ED_25519_CURVE_SPEC)
                return ParsedKey(keyId, EdDSAPublicKey(spec))
            }
            throw IllegalArgumentException("公钥文本无有效行")
        }
    }
}

/**
 * 信任锚 —— 补丁通道公钥（唯一事实源 = 主仓 ChannelSignatureVerifier TRUSTED_KEYS，
 * 轮换走双公钥：新增不替换）。
 */
object TrustAnchors {
    const val CHANNEL_PUBLIC_KEY: String =
        "untrusted comment: Abyss-Tools manifest signing public key (meng4117222)\n" +
            "RWRx16ORC4gsdxs6DsnctDYagiRptPX1NgFcVpQNYqh/BXGhPAHebh3B"
}
