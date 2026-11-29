package com.abyss.plugin.virusguard.data.rulepack

import com.abyss.plugin.virusguard.engine.BehaviorFlag
import com.abyss.plugin.virusguard.engine.BuiltInRules
import com.abyss.plugin.virusguard.engine.ShieldRules
import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.KeyPairGenerator
import net.i2p.crypto.eddsa.EdDSAPrivateKey
import net.i2p.crypto.eddsa.EdDSAPublicKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** 规则包：编解码 / 合并 / 验签门禁（fail-closed）。 */
class RulePackTest {

    private val packJson = """
    {
      "schema": "abyss-rulepack-v1",
      "id": "demo-pack",
      "name": "演示特征库",
      "version": "2026.11.1",
      "desc": "测试",
      "packageNameBlocklist": ["com.evil.new.*"],
      "hashBlocklist": ["abababababababababababababababababababababababababababababababab"],
      "hashFamilies": {"abababababababababababababababababababababababababababababababab": "spyware"},
      "tokenRules": [{"pattern": "eviltoken", "family": "spyware"}],
      "behaviorSequences": [{"name": "x", "flags": ["SMS_BURST", "CONTACT_HARVEST"], "points": 60, "family": "spyware"}],
      "suspiciousTlds": ["zip"],
      "familyProfiles": [{"family": "spyware", "templates": ["apk stealth monitor hidden_icon clipboard_poll"]}]
    }
    """.trimIndent()

    @Test
    fun `编解码 - JSON 到规则再合并 内置种子保留`() {
        val pack = RulePackCodec.parse(packJson)
        assertEquals("abyss-rulepack-v1", pack.schema)
        val rules = RulePackCodec.merge(BuiltInRules.RULES, RulePackCodec.toRules(pack))
        assertTrue("com.evil.new.*" in rules.packageNameBlocklist)
        assertTrue("com.bank.update.*" in rules.packageNameBlocklist)
        assertTrue("ab".repeat(32) in rules.hashBlocklist)
        assertEquals("spyware", rules.hashFamilies["ab".repeat(32)])
        assertTrue(rules.tokenRules.any { it.family == "spyware" && it.pattern.pattern == "eviltoken" })
        assertTrue(rules.behaviorSequences.any { it.flags == setOf(BehaviorFlag.SMS_BURST, BehaviorFlag.CONTACT_HARVEST) })
        assertTrue("zip" in rules.suspiciousTlds)
        assertTrue(rules.familyProfiles.any { it.family == "spyware" })
        // 再序列化 → 再解析，往返稳定
        val again = RulePackCodec.parse(RulePackCodec.toJson(pack))
        assertEquals(pack, again)
    }

    @Test
    fun `非法包 - schema 错误拒绝`() {
        assertThrows(RulePackException::class.java) { RulePackCodec.parse(packJson.replace("abyss-rulepack-v1", "other")) }
    }

    @Test
    fun `非法包 - 版本非 SemVer 拒绝`() {
        assertThrows(RulePackException::class.java) { RulePackCodec.parse(packJson.replace("\"2026.11.1\"", "\"v1\"")) }
    }

    @Test
    fun `非法包 - 未知行为原语拒绝`() {
        // 语法层（parse）放行、语义层（toRules）拒绝 —— 两层都是 fail-closed
        val bad = RulePackCodec.parse(packJson.replace("SMS_BURST", "NOT_A_FLAG"))
        assertThrows(RulePackException::class.java) { RulePackCodec.toRules(bad) }
    }

    @Test
    fun `非法包 - 坏正则拒绝`() {
        assertThrows(RulePackException::class.java) {
            RulePackCodec.toRules(RulePackCodec.parse(packJson).copy(tokenRules = listOf(TokenRuleJson("([", "x"))))
        }
    }

    @Test
    fun `非法包 - 非 JSON 文本拒绝`() {
        assertThrows(RulePackException::class.java) { RulePackCodec.parse("not json") }
    }

    @Test
    fun `仓库 - 验签通过的包合并进规则 被拒的包如实上报且不部分应用`() {
        val (publicKeyText, privateKey, keyId) = generateKey("packkey1")
        val bytes = packJson.toByteArray()
        val signature = sign(privateKey, keyId, bytes, "pack")
        val source = PackSource { name ->
            when (name) {
                "demo.json" -> bytes
                "demo.json.minisig" -> signature.toByteArray()
                "unsigned.json" -> bytes
                else -> null
            }
        }
        val repo = RulePackRepository(MinisignVerifier(publicKeyText), source)
        val loaded = repo.load(listOf("demo.json", "unsigned.json", "missing.json"))
        assertEquals(1, loaded.packs.size)
        assertEquals(2, loaded.rejected.size)
        assertTrue(loaded.rejected.any { it.first == "unsigned.json" && it.second.contains("缺少签名") })
        assertTrue(loaded.rejected.any { it.first == "missing.json" && it.second.contains("不存在") })
        assertTrue("com.evil.new.*" in loaded.rules.packageNameBlocklist)
        assertTrue(BuiltInRules.RULES.packageNameBlocklist.all { it in loaded.rules.packageNameBlocklist })
    }

    @Test
    fun `仓库 - 内容被改后同一签名验不过`() {
        val (publicKeyText, privateKey, keyId) = generateKey("packkey1")
        val signature = sign(privateKey, keyId, packJson.toByteArray(), "pack")
        val tampered = packJson.replace("com.evil.new.*", "com.evil.updated.*").toByteArray()
        val repo = RulePackRepository(
            MinisignVerifier(publicKeyText),
            PackSource { name -> if (name == "p.json") tampered else if (name == "p.json.minisig") signature.toByteArray() else null },
        )
        val loaded = repo.load(listOf("p.json"), base = ShieldRules.EMPTY)
        assertTrue(loaded.packs.isEmpty())
        assertTrue(loaded.rejected.single().second.contains("验签失败"))
        assertEquals(ShieldRules.EMPTY, loaded.rules)
    }

    @Test
    fun `仓库 - 真实通道公钥验真实夹具`() {
        val repo = RulePackRepository(
            MinisignVerifier(TrustAnchors.CHANNEL_PUBLIC_KEY),
            PackSource { name ->
                when (name) {
                    "index.json" -> javaClass.getResourceAsStream("/patchchannel/index.json")!!.readBytes()
                    "index.json.minisig" -> javaClass.getResourceAsStream("/patchchannel/index.json.minisig")!!.readBytes()
                    else -> null
                }
            },
        )
        // 补丁通道 index 不是规则包格式：验签通过、但在 JSON 解析阶段被拒 ——
        // 失败原因不是「验签失败」即证明验签环节已通过（fail-closed 链路顺序正确）
        val result = repo.loadVerified("index.json")
        assertTrue(result.isFailure)
        val message = result.exceptionOrNull()!!.message!!
        assertFalse(message.contains("验签失败"))
        assertTrue(message.contains("解析失败") || message.contains("schema 非法"))
    }

    private fun generateKey(keyIdText: String): Triple<String, EdDSAPrivateKey, ByteArray> {
        val pair = KeyPairGenerator().generateKeyPair()
        val keyId = ByteArray(8) { if (it < keyIdText.length) keyIdText[it].code.toByte() else 0 }
        val pub = pair.public as EdDSAPublicKey
        val blob = byteArrayOf(0x45, 0x64) + keyId + pub.a.toByteArray()
        return Triple("untrusted comment: k\n" + Base64.getEncoder().encodeToString(blob), pair.private as EdDSAPrivateKey, keyId)
    }

    private fun sign(privateKey: EdDSAPrivateKey, keyId: ByteArray, message: ByteArray, trustedComment: String): String {
        val engine = EdDSAEngine().apply { initSign(privateKey) }
        val sigBlob = byteArrayOf(0x45, 0x64) + keyId + engine.signOneShot(message)
        val globalEngine = EdDSAEngine().apply { initSign(privateKey) }
        val globalBlob = byteArrayOf(0x45, 0x64) + keyId + globalEngine.signOneShot(sigBlob + trustedComment.toByteArray())
        val enc = Base64.getEncoder()
        return listOf("untrusted comment: t", enc.encodeToString(sigBlob), "trusted comment: $trustedComment", enc.encodeToString(globalBlob)).joinToString("\n")
    }
}
