package io.github.wechatbox.hook

import java.io.File

/**
 * 扫描缓存写在微信自己的 files 目录。LSPosed 提供给目标进程的 RemotePreferences
 * 是只读的，不能在微信进程里 edit()，因此缓存不能写远程配置。
 */
data class ScanCacheData(
    val antiRevoke: List<MethodRef>,
    val tablet: List<TabletTarget>,
    val tipPlan: TipPlan?,
)

object ScanCache {
    private const val HEADER = "wechatbox_scan_v4"

    fun load(file: File, expectedSig: String): ScanCacheData? {
        if (!file.isFile) return null
        val lines = runCatching { file.readLines() }.getOrNull() ?: return null
        if (lines.size < 4 || lines[0] != HEADER || lines[1] != expectedSig) return null

        var index = 2
        val antiCount = lines.getOrNull(index++)?.toIntOrNull() ?: return null
        if (antiCount < 0 || index + antiCount > lines.size) return null
        val anti = ArrayList<MethodRef>(antiCount)
        repeat(antiCount) {
            anti += MethodRef.decode(lines[index++]) ?: return null
        }

        val tabletCount = lines.getOrNull(index++)?.toIntOrNull() ?: return null
        if (tabletCount < 0 || index + tabletCount > lines.size) return null
        val tablet = ArrayList<TabletTarget>(tabletCount)
        repeat(tabletCount) {
            val line = lines[index++]
            val sep = line.indexOf('\t')
            val method = MethodRef.decode(if (sep >= 0) line.substring(0, sep) else line) ?: return null
            val cacheFields = if (sep >= 0) {
                line.substring(sep + 1).split(',').filter { it.isNotEmpty() }
            } else {
                emptyList()
            }
            tablet += TabletTarget(method, cacheFields)
        }

        val hasTip = lines.getOrNull(index++)?.toIntOrNull() ?: return null
        var tipPlan: TipPlan? = null
        if (hasTip == 1) {
            val query = lines.getOrNull(index++)?.let { MethodRef.decode(it) } ?: return null
            val insert = lines.getOrNull(index++)?.let { MethodRef.decode(it) } ?: return null
            val messageClass = lines.getOrNull(index++) ?: return null
            val getMsgId = lines.getOrNull(index++) ?: return null
            val getCreateTime = lines.getOrNull(index++) ?: return null

            val chainCount = lines.getOrNull(index++)?.toIntOrNull() ?: return null
            if (chainCount < 0 || chainCount > 32) return null
            val chains = ArrayList<List<MethodRef>>(chainCount)
            repeat(chainCount) {
                val stepCount = lines.getOrNull(index++)?.toIntOrNull() ?: return null
                if (stepCount <= 0 || stepCount > 8) return null
                val steps = ArrayList<MethodRef>(stepCount)
                repeat(stepCount) {
                    val step = lines.getOrNull(index++)?.let { MethodRef.decode(it) } ?: return null
                    steps += step
                }
                chains += steps
            }

            val setterCount = lines.getOrNull(index++)?.toIntOrNull() ?: return null
            if (setterCount < 0 || setterCount > 32) return null
            val setters = LinkedHashMap<String, MethodRef>()
            repeat(setterCount) {
                val line = lines.getOrNull(index++) ?: return null
                val sep = line.indexOf('\t')
                if (sep <= 0) return null
                val key = line.substring(0, sep)
                val ref = MethodRef.decode(line.substring(sep + 1)) ?: return null
                setters[key] = ref
            }
            tipPlan = TipPlan(
                providerChains = chains,
                query = query,
                insert = insert,
                messageClass = messageClass,
                setters = setters,
                getMsgId = getMsgId,
                getCreateTime = getCreateTime,
            )
        } else if (hasTip != 0) {
            return null
        }

        return ScanCacheData(antiRevoke = anti, tablet = tablet, tipPlan = tipPlan)
    }

    fun save(file: File, sig: String, data: ScanCacheData) {
        runCatching {
            val content = buildString {
                append(HEADER).append('\n')
                append(sig).append('\n')
                append(data.antiRevoke.size).append('\n')
                data.antiRevoke.forEach { append(it.encode()).append('\n') }
                append(data.tablet.size).append('\n')
                data.tablet.forEach {
                    append(it.method.encode()).append('\t').append(it.cacheFields.joinToString(",")).append('\n')
                }
                val tip = data.tipPlan
                if (tip == null) {
                    append("0\n")
                } else {
                    append("1\n")
                    append(tip.query.encode()).append('\n')
                    append(tip.insert.encode()).append('\n')
                    append(tip.messageClass).append('\n')
                    append(tip.getMsgId).append('\n')
                    append(tip.getCreateTime).append('\n')
                    append(tip.providerChains.size).append('\n')
                    for (chain in tip.providerChains) {
                        append(chain.size).append('\n')
                        chain.forEach { append(it.encode()).append('\n') }
                    }
                    append(tip.setters.size).append('\n')
                    for ((key, ref) in tip.setters) {
                        append(key).append('\t').append(ref.encode()).append('\n')
                    }
                }
            }
            file.parentFile?.mkdirs()
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.writeText(content)
            if (!tmp.renameTo(file)) {
                file.writeText(content)
                tmp.delete()
            }
        }
    }
}
