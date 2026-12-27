package com.abyss.plugin.virusguard.pipeline

import java.io.File

/**
 * 文件分片存储（纯 java.io，无 Android 依赖）：每个分片一个文本文件 `<dir>/<prefix>.sig`，
 * 每行 `sha256,name`（# 开头为注释）。写入先落临时文件再原子改名，读坏行跳过 ——
 * 单个坏分片不影响其它分片（但坏分片本身按空处理，不会把脏数据喂进判定）。
 */
class FileSignatureShardStore(private val dir: File) : SignatureShardStore {

    override fun shardPrefixes(): Set<String> =
        dir.listFiles { f -> f.isFile && f.name.endsWith(".sig") }
            ?.map { it.name.removeSuffix(".sig") }?.toSet().orEmpty()

    override fun readShard(prefix: String): List<SignatureEntry> {
        val f = File(dir, "$prefix.sig")
        if (!f.isFile) return emptyList()
        return runCatching {
            f.readLines().mapNotNull { line ->
                val l = line.trim()
                if (l.isEmpty() || l.startsWith("#")) return@mapNotNull null
                val idx = l.indexOf(',')
                if (idx <= 0) return@mapNotNull null
                val sha = l.substring(0, idx).trim().lowercase()
                val name = l.substring(idx + 1).trim()
                if (sha.length != 64 || name.isEmpty()) return@mapNotNull null
                runCatching { SignatureEntry(sha, name) }.getOrNull()
            }
        }.getOrDefault(emptyList())
    }

    override fun writeShard(prefix: String, entries: List<SignatureEntry>) {
        runCatching {
            dir.mkdirs()
            val tmp = File(dir, "$prefix.sig.tmp")
            tmp.bufferedWriter().use { w ->
                w.write("# abyss-signature-shard-v1\n")
                entries.forEach { w.write("${it.sha256},${it.name.replace(',', '_')}\n") }
            }
            if (!tmp.renameTo(File(dir, "$prefix.sig"))) {
                tmp.delete()
            }
        }
    }

    override fun removeShard(prefix: String) {
        runCatching { File(dir, "$prefix.sig").delete() }
    }

    override fun removeAll() {
        runCatching {
            dir.listFiles { f -> f.isFile && f.name.endsWith(".sig") }?.forEach { it.delete() }
        }
    }

    /** 分片条目数（不解析整行语义，仅供 UI 展示）。 */
    fun countEntries(prefix: String): Int = readShard(prefix).size
}
