package com.abyss.plugin.virusguard.data.rulepack

import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.KeyPairGenerator
import net.i2p.crypto.eddsa.EdDSAPrivateKey
import net.i2p.crypto.eddsa.EdDSAPublicKey
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** 端上 minisign 验签：真实通道夹具 + 生成密钥往返 + 各类篡改 fail-closed。 */
class MinisignVerifierTest {

    private fun fixture(name: String): ByteArray =
        javaClass.getResourceAsStream("/patchchannel/$name")!!.readBytes()

    @Test
    fun `真实补丁通道夹具 - 仓库内 patches index 与 minisig 互验通过`() {
        val verifier = MinisignVerifier(TrustAnchors.CHANNEL_PUBLIC_KEY)
        val message = fixture("index.json")
        val signature = fixture("index.json.minisig").decodeToString()
        assertTrue("仓库自身的补丁通道签名必须能被端上验签", verifier.verify(signature, message))
    }

    @Test
    fun `内容被改一字节 - 验签失败`() {
        val verifier = MinisignVerifier(TrustAnchors.CHANNEL_PUBLIC_KEY)
        val message = fixture("index.json")
        val signature = fixture("index.json.minisig").decodeToString()
        val tampered = message.copyOf().also { it[it.size - 2] = (it[it.size - 2].toInt() xor 0x01).toByte() }
        assertFalse(verifier.verify(signature, tampered))
    }

    @Test
    fun `公钥不匹配 - 验签失败 公钥文本非法 - 构造即拒绝`() {
        val verifier = MinisignVerifier(TrustAnchors.CHANNEL_PUBLIC_KEY)
        val message = fixture("index.json")
        val signature = fixture("index.json.minisig").decodeToString()
        // 用另一把合法形态的公钥验：keynum 与签名不配对
        val other = MinisignVerifier(generateKey("otherkey").first)
        assertFalse(other.verify(signature, message))
        assertTrue(verifier.verify(signature, message))
        assertThrows(IllegalArgumentException::class.java) { MinisignVerifier("not a key") }
    }

    @Test
    fun `生成密钥往返 - 端上验签与 minisign 四行格式一致`() {
        val (publicKeyText, privateKey, keyId) = generateKey("testkey1")
        val verifier = MinisignVerifier(publicKeyText)
        val message = """{"schema":"abyss-rulepack-v1","id":"pack"}""".toByteArray()
        val signature = sign(privateKey, keyId, message, "rule-pack-test")
        assertTrue(verifier.verify(signature, message))
        assertFalse("改消息后必须失败", verifier.verify(signature, "other".toByteArray()))
    }

    @Test
    fun `签名搬运 - 换 trusted comment 后 global signature 失败`() {
        val (publicKeyText, privateKey, keyId) = generateKey("testkey1")
        val verifier = MinisignVerifier(publicKeyText)
        val message = "payload".toByteArray()
        val signature = sign(privateKey, keyId, message, "original-comment")
        val forged = signature.replace("original-comment", "evil-comment")
        assertFalse(verifier.verify(forged, message))
    }

    @Test
    fun `格式残缺 - 缺 global 行 与 非 base64 与 空文本 一律失败`() {
        val (publicKeyText, privateKey, keyId) = generateKey("testkey1")
        val verifier = MinisignVerifier(publicKeyText)
        val message = "payload".toByteArray()
        val signature = sign(privateKey, keyId, message, "c")
        val lines = signature.lines().filter { it.isNotBlank() }
        assertFalse(verifier.verify(lines.take(3).joinToString("\n"), message))
        assertFalse(verifier.verify(lines[0] + "\n!!!notbase64!!!\n" + lines[2] + "\n" + lines[3], message))
        assertFalse(verifier.verify("", message))
        assertFalse(verifier.verify(signature, ByteArray(0)))
    }

    /* ── 测试侧签名器（与 CI minisign_py.sign_message 同格式）──────────────── */

    private fun generateKey(keyIdText: String): Triple<String, EdDSAPrivateKey, ByteArray> {
        val pair = KeyPairGenerator().generateKeyPair()
        val priv = pair.private as EdDSAPrivateKey
        val pub = pair.public as EdDSAPublicKey
        val keyId = ByteArray(8) { if (it < keyIdText.length) keyIdText[it].code.toByte() else 0 }
        val blob = byteArrayOf(0x45, 0x64) + keyId + pub.a.toByteArray()
        return Triple("untrusted comment: test key\n" + Base64.getEncoder().encodeToString(blob), priv, keyId)
    }

    private fun sign(privateKey: EdDSAPrivateKey, keyId: ByteArray, message: ByteArray, trustedComment: String): String {
        val engine = EdDSAEngine()
        engine.initSign(privateKey)
        val sigBlob = byteArrayOf(0x45, 0x64) + keyId + engine.signOneShot(message)
        val globalEngine = EdDSAEngine()
        globalEngine.initSign(privateKey)
        val globalSig = globalEngine.signOneShot(sigBlob + trustedComment.toByteArray(Charsets.UTF_8))
        val globalBlob = byteArrayOf(0x45, 0x64) + keyId + globalSig
        val enc = Base64.getEncoder()
        return listOf(
            "untrusted comment: signature from test key",
            enc.encodeToString(sigBlob),
            "trusted comment: $trustedComment",
            enc.encodeToString(globalBlob),
        ).joinToString("\n")
    }
}
