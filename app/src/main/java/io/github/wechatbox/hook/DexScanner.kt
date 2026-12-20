package io.github.wechatbox.hook

import java.io.File
import java.util.zip.ZipFile

/**
 * 目标方法描述。class/方法名来自运行时扫描，不依赖固定混淆名。
 */
data class MethodRef(
    val className: String,
    val methodName: String,
    val returnType: String,
    val paramTypes: List<String>,
) {
    fun encode(): String = listOf(
        className,
        methodName,
        returnType,
        paramTypes.joinToString(","),
    ).joinToString("|")

    companion object {
        fun decode(value: String): MethodRef? {
            val parts = value.split('|', limit = 4)
            if (parts.size != 4) return null
            if (parts[0].isBlank() || parts[1].isBlank()) return null
            val params = if (parts[3].isBlank()) emptyList() else parts[3].split(',')
            return MethodRef(parts[0], parts[1], parts[2], params)
        }
    }
}

/**
 * 撤回提示插入方案：全部由 DEX 结构扫描得到，随微信版本变化自动重新解析。
 */
data class TipPlan(
    val providerChains: List<List<MethodRef>>,
    val query: MethodRef,
    val insert: MethodRef,
    val messageClass: String,
    val setters: Map<String, MethodRef>,
    val getMsgId: String,
    val getCreateTime: String,
)

data class TabletTarget(
    val method: MethodRef,
    val cacheFields: List<String>,
)

data class ScanResult(
    val antiRevoke: List<MethodRef>,
    val tablet: List<TabletTarget>,
    val tipPlan: TipPlan?,
)

private data class ClassMeta(
    val superName: String?,
    val interfaces: List<String>,
    val zipPath: String,
    val dexName: String,
)

private data class FieldRef(
    val owner: String,
    val type: String,
    val name: String,
)

private data class FieldOps(
    val iputFields: List<FieldRef>,
    val igetFields: List<FieldRef>,
    val iputCount: Int,
    val hasBooleanIput: Boolean,
)

private data class CandidateDetail(
    val strings: List<String>,
    val invokes: List<MethodRef>,
)

private data class AntiCandidate(
    val method: MethodRef,
    val detail: CandidateDetail,
)

private data class TabletCandidate(
    val method: MethodRef,
    val anchors: Set<String>,
    val cacheFields: List<String>,
)

/**
 * 轻量 DEX 扫描器：只解析 class_def / class_data / code_item，不依赖隐藏 API 或 native 库。
 * - 防撤回：按 (String, long, Object, String, String, String) -> void 结构匹配，
 *   并结合撤回协议字符串调用链与日志锚点排序；不再写死第三参类型。
 * - 平板模式：扫描引用 "eebbk" / "inTabletEnv" 的 boolean 方法。
 * - 撤回提示：从防撤回方法调用关系推导消息存储、查询/插入方法、消息实体层级、
 *   各字段 setter/getter，不写死任何混淆类名或方法名。
 */
object DexScanner {
    private const val TABLET_STRING = "eebbk"

    /**
     * 平板环境日志/分支锚点。不同微信版本混淆名会变化，但这类日志文案长期保留；
     * 新版加入新厂商时只需追加到列表即可，不需要改 Hook 逻辑。
     */
    private val TABLET_ANCHORS = listOf(
        "inTabletEnv",
        "isEebbkPad",
        "isHWTablet",
        "isHonorTablet",
        "isMiTablet",
        "isOppoTablet",
        "isVIVOTablet",
        "isTCLTablet",
        "isP8Pad",
        "no tablet condition matched",
    )
    private const val PROTOCOL_ANCHOR = ".sysmsg.revokemsg."
    private const val FLAG_TABLET = 1
    private const val FLAG_PROTOCOL = 2

    private const val FLAG_MSGID = "field_msgId"
    private const val FLAG_MSGSVRID = "field_msgSvrId"
    private const val FLAG_TYPE = "field_type"
    private const val FLAG_STATUS = "field_status"
    private const val FLAG_ISSEND = "field_isSend"
    private const val FLAG_CREATETIME = "field_createTime"
    private const val FLAG_TALKER = "field_talker"
    private const val FLAG_CONTENT = "field_content"
    private const val FLAG_RESERVED = "field_reserved"

    private val SETTER_KEYS = linkedMapOf(
        "talker" to FLAG_TALKER,
        "content" to FLAG_CONTENT,
        "type" to FLAG_TYPE,
        "createTime" to FLAG_CREATETIME,
        "isSend" to FLAG_ISSEND,
        "status" to FLAG_STATUS,
        "reserved" to FLAG_RESERVED,
    )
    private val ALL_FIELDS = (SETTER_KEYS.values + listOf(FLAG_MSGID, FLAG_CREATETIME, FLAG_MSGSVRID)).toSet()

    private val ANTI_STRING_MARKERS = listOf(
        "doRevokeMsg",
        "revokemsg",
        "RevokeMsg",
        "summerbadcr get a revoke",
        "BigBallSysCmdMsgConsumer",
    )

    private val dexNameRegex = Regex("""classes\d*\.dex""")

    fun scan(apkPaths: List<String>, onLog: (String) -> Unit = {}): ScanResult {
        val classes = HashMap<String, ClassMeta>()
        val fieldOwners = HashMap<String, MutableSet<String>>()
        val tablet = LinkedHashMap<String, TabletCandidate>()
        val insertCandidates = LinkedHashSet<MethodRef>()
        val callerTargets = HashSet<String>()
        val antiCandidates = LinkedHashMap<String, AntiCandidate>()

        for (zipPath in apkPaths.distinct()) {
            val file = File(zipPath)
            if (!file.isFile) continue
            try {
                ZipFile(file).use { zip ->
                    val dexNames = zip.entries().asSequence()
                        .map { it.name }
                        .filter { dexNameRegex.matches(it) }
                        .sorted()
                        .toList()
                    for (dexName in dexNames) {
                        val bytes = zip.getInputStream(zip.getEntry(dexName)).use { it.readBytes() }
                        try {
                            val parser = DexParser(bytes)

                            val targetFields = parser.targetFieldRefs(ALL_FIELDS)
                            for (f in targetFields.values) {
                                fieldOwners.getOrPut(f.owner) { LinkedHashSet() }.add(f.name)
                            }

                            val tabletIdx = parser.findStringIndices { value ->
                                value == TABLET_STRING || TABLET_ANCHORS.any { value.contains(it) }
                            }
                            val protocolIdx = parser.findStringIndices { it.contains(PROTOCOL_ANCHOR) }

                            for (cf in parser.classDefs()) {
                                classes[cf.name] = ClassMeta(cf.superName, cf.interfaces, zipPath, dexName)
                                val dataOff = cf.classDataOff
                                if (dataOff == 0) continue
                                parser.forEachDeclaredMethod(dataOff) { ref, codeOff ->
                                    if (codeOff == 0) return@forEachDeclaredMethod
                                    if (isGenericAnti(ref)) {
                                        antiCandidates[ref.encode()] = AntiCandidate(
                                            ref,
                                            parser.collectDetail(codeOff),
                                        )
                                    }
                                    if (isInsertCandidate(ref)) {
                                        insertCandidates += ref
                                    }
                                    val flags = parser.scanCodeFlags(codeOff, tabletIdx, protocolIdx)
                                    if ((flags and FLAG_TABLET) != 0 &&
                                        (ref.returnType == "Z" || ref.returnType == "Ljava/lang/Boolean;") &&
                                        ref.className.startsWith("com.tencent.mm.") &&
                                        !ref.className.startsWith("com.tencent.mm.plugin.webview.")
                                    ) {
                                        val anchors = parser.collectStrings(codeOff)
                                            .filter { value ->
                                                value == TABLET_STRING || TABLET_ANCHORS.any { value.contains(it) }
                                            }
                                            .toSet()
                                        if (anchors.isNotEmpty()) {
                                            val cacheFields = parser.staticBooleanWrites(codeOff, ref.className)
                                            tablet[ref.encode()] = TabletCandidate(ref, anchors, cacheFields)
                                        }
                                    }
                                    if ((flags and FLAG_PROTOCOL) != 0) {
                                        for (invoked in parser.collectInvokes(codeOff)) {
                                            callerTargets += invoked.encode()
                                        }
                                    }
                                }
                            }
                        } catch (t: Throwable) {
                            onLog("跳过 $dexName: ${t.message}")
                        }
                    }
                }
            } catch (t: Throwable) {
                onLog("读取 $zipPath 失败: ${t.message}")
            }
        }

        val scored = antiCandidates.values.map { candidate ->
            var score = 0
            if (candidate.method.encode() in callerTargets) score += 100
            if (candidate.detail.strings.any { s -> ANTI_STRING_MARKERS.any { s.contains(it) } }) score += 50
            if (candidate.method.className.startsWith("com.tencent.mm.")) score += 20
            candidate to score
        }
        val qualified = scored.filter { it.second >= 70 }
            .sortedWith(
                compareByDescending<Pair<AntiCandidate, Int>> { it.second }
                    .thenBy { it.first.method.className }
                    .thenBy { it.first.method.methodName },
            )
        val chosen = when {
            qualified.isNotEmpty() -> qualified
            // 锚点全部变化时：整个微信只有唯一结构匹配，仍可安全使用。
            scored.size == 1 -> scored
            else -> emptyList()
        }
        if (chosen.isEmpty() && antiCandidates.isNotEmpty()) {
            onLog("防撤回目标匹配 ${antiCandidates.size} 个但锚点不足，已跳过")
        }

        val antiRefs = chosen.map { it.first.method }.distinct()
        val tipPlan = if (antiRefs.isEmpty()) {
            null
        } else {
            deriveTipPlan(
                chosen.map { it.first },
                classes,
                fieldOwners,
                insertCandidates,
                apkPaths,
                onLog,
            )
        }
        if (tipPlan == null && antiRefs.isNotEmpty()) {
            onLog("撤回提示方案解析失败，仅保留防撤回")
        }

        val tabletRefs = selectTabletTargets(tablet.values.toList(), onLog)

        return ScanResult(
            antiRevoke = antiRefs,
            tablet = tabletRefs,
            tipPlan = tipPlan,
        )
    }

    private fun selectTabletTargets(
        candidates: List<TabletCandidate>,
        onLog: (String) -> Unit,
    ): List<TabletTarget> {
        if (candidates.isEmpty()) return emptyList()
        val scored = candidates
            .map { it to tabletScore(it) }
            .sortedWith(
                compareByDescending<Pair<TabletCandidate, Int>> { it.second }
                    .thenBy { it.first.method.className }
                    .thenBy { it.first.method.methodName },
            )
        scored.forEach { (candidate, score) ->
            onLog(
                "平板候选: ${candidate.method.className}.${candidate.method.methodName}" +
                    " score=$score cache=${candidate.cacheFields}",
            )
        }
        val best = scored.first().second
        // 结构最完整的候选通常就是平板环境总判断；分数接近的候选可能是分厂商判断，一并 Hook。
        val selected = if (best < 4) {
            scored.take(1)
        } else {
            val threshold = maxOf(4, best - 4)
            scored.filter { it.second >= threshold }.take(3)
        }
        return selected.map { TabletTarget(it.first.method, it.first.cacheFields) }
    }

    private fun tabletScore(candidate: TabletCandidate): Int {
        var score = 0
        if (candidate.anchors.any { it.contains("inTabletEnv") }) score += 4
        if (TABLET_STRING in candidate.anchors) score += 2
        if (candidate.anchors.size >= 2) score += 2
        if (candidate.anchors.any { it.contains("Tablet") || it.contains("Pad") }) score += 1
        if (candidate.method.className.contains(".ui.")) score += 2
        if (candidate.cacheFields.isNotEmpty()) score += 2
        if (candidate.method.paramTypes.size <= 2) score += 1
        return score
    }

    private fun deriveTipPlan(
        antiCandidates: List<AntiCandidate>,
        classes: Map<String, ClassMeta>,
        fieldOwners: Map<String, Set<String>>,
        insertCandidates: Set<MethodRef>,
        apkPaths: List<String>,
        onLog: (String) -> Unit,
    ): TipPlan? {
        for (candidate in antiCandidates) {
            val invokes = candidate.detail.invokes
            val queries = invokes.filter { ref ->
                ref.paramTypes.size == 2 &&
                    ref.paramTypes[0] == "Ljava/lang/String;" &&
                    ref.paramTypes[1] == "J" &&
                    ref.returnType.startsWith("L") &&
                    !ref.methodName.startsWith("<")
            }
            for (query in queries) {
                val messageClass = descriptorToClassName(query.returnType) ?: continue
                val messageChain = hierarchyOf(messageClass, classes)
                if (messageChain.isEmpty()) continue
                val messageFields = messageChain.flatMap { fieldOwners[it].orEmpty() }.toSet()
                if (!messageFields.containsAll(listOf(FLAG_TALKER, FLAG_CONTENT, FLAG_TYPE, FLAG_RESERVED))) continue

                val storeClass = query.className
                val storeChain = hierarchyOf(storeClass, classes)
                val insert = insertCandidates
                    .filter { it.paramTypes[0] == query.returnType && storeChain.contains(it.className) }
                    .sortedWith(compareByDescending<MethodRef> { it.className == storeClass }.thenBy { it.className })
                    .firstOrNull() ?: continue

                val zeroArg = invokes.filter {
                    it.paramTypes.isEmpty() && !it.methodName.startsWith("<") && it.returnType.startsWith("L")
                }
                val chains = ArrayList<List<MethodRef>>()
                for (r1 in zeroArg) {
                    val providerType = descriptorToClassName(r1.returnType) ?: continue
                    for (r2 in zeroArg) {
                        val r2Type = descriptorToClassName(r2.returnType)
                        if (r2.className == providerType && r2Type != null &&
                            (r2Type == storeClass || storeChain.contains(r2Type))
                        ) {
                            chains += listOf(r1, r2)
                        }
                    }
                }
                for (r1 in zeroArg) {
                    if (descriptorToClassName(r1.returnType) == storeClass) {
                        chains += listOf(r1)
                    }
                }
                if (chains.isEmpty()) continue

                val bindings = resolveBindings(messageChain, classes, apkPaths, onLog) ?: continue
                return TipPlan(
                    providerChains = chains.distinct().sortedByDescending { it.size },
                    query = query,
                    insert = insert,
                    messageClass = messageClass,
                    setters = bindings.setters,
                    getMsgId = bindings.getMsgId,
                    getCreateTime = bindings.getCreateTime,
                )
            }
        }
        return null
    }

    private data class Bindings(
        val setters: Map<String, MethodRef>,
        val getMsgId: String,
        val getCreateTime: String,
    )

    private data class ScoredMethod(val ref: MethodRef, val score: Int)

    private fun resolveBindings(
        messageChain: List<String>,
        classes: Map<String, ClassMeta>,
        apkPaths: List<String>,
        onLog: (String) -> Unit,
    ): Bindings? {
        val chainSet = messageChain.toSet()
        val byZip = messageChain.mapNotNull { name ->
            classes[name]?.let { it.zipPath to it.dexName }
        }.distinct().groupBy({ it.first }, { it.second })
        val setterBest = HashMap<String, ScoredMethod>()
        var msgIdBest: ScoredMethod? = null
        var createTimeBest: ScoredMethod? = null
        val fieldToKey = SETTER_KEYS.entries.associate { (k, v) -> v to k }

        for ((zipPath, dexNames) in byZip) {
            try {
                ZipFile(File(zipPath)).use { zip ->
                    for (dexName in dexNames.distinct()) {
                        val bytes = zip.getInputStream(zip.getEntry(dexName)).use { it.readBytes() }
                        try {
                            val parser = DexParser(bytes)
                            val fieldMap = parser.targetFieldRefs(ALL_FIELDS)
                            for (cf in parser.classDefs()) {
                                if (!chainSet.contains(cf.name) || cf.classDataOff == 0) continue
                                parser.forEachDeclaredMethod(cf.classDataOff) { ref, codeOff ->
                                    if (codeOff == 0 || ref.methodName.startsWith("<")) return@forEachDeclaredMethod
                                    if (ref.returnType == "V" && ref.paramTypes.size == 1) {
                                        val ops = parser.scanFieldOps(codeOff, fieldMap)
                                        for (field in ops.iputFields) {
                                            if (field.type != ref.paramTypes[0] || !chainSet.contains(field.owner)) continue
                                            val key = fieldToKey[field.name] ?: continue
                                            var score = 100
                                            if (ops.hasBooleanIput) score += 20
                                            if (ops.iputCount <= 4) score += 10
                                            if (ref.className == field.owner) score += 5
                                            score -= ops.iputCount
                                            val current = setterBest[key]
                                            if (current == null || score > current.score) {
                                                setterBest[key] = ScoredMethod(ref, score)
                                            }
                                        }
                                    }
                                    if (ref.returnType == "J" && ref.paramTypes.isEmpty()) {
                                        val ops = parser.scanFieldOps(codeOff, fieldMap)
                                        for (field in ops.igetFields) {
                                            var score = 100
                                            if (ops.igetFields.size <= 2) score += 5
                                            if (ops.iputCount == 0) score += 5
                                            when (field.name) {
                                                FLAG_MSGID -> {
                                                    if (ref.methodName == "getMsgId") score += 10
                                                    val current = msgIdBest
                                                    if (current == null || score > current.score) {
                                                        msgIdBest = ScoredMethod(ref, score)
                                                    }
                                                }
                                                FLAG_CREATETIME -> {
                                                    if (ref.methodName == "getCreateTime") score += 10
                                                    val current = createTimeBest
                                                    if (current == null || score > current.score) {
                                                        createTimeBest = ScoredMethod(ref, score)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } catch (t: Throwable) {
                            onLog("解析消息实体失败 $dexName: ${t.message}")
                        }
                    }
                }
            } catch (t: Throwable) {
                onLog("读取消息实体 dex 失败: ${t.message}")
            }
        }

        if (setterBest.size < SETTER_KEYS.size) {
            val missing = SETTER_KEYS.keys.filter { !setterBest.containsKey(it) }
            onLog("消息字段 setter 缺失: $missing")
            return null
        }
        return Bindings(
            setters = setterBest.mapValues { it.value.ref },
            getMsgId = msgIdBest?.ref?.methodName ?: "getMsgId",
            getCreateTime = createTimeBest?.ref?.methodName ?: "getCreateTime",
        )
    }

    private fun hierarchyOf(start: String, classes: Map<String, ClassMeta>): List<String> {
        val result = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()
        queue += start
        while (queue.isNotEmpty()) {
            val name = queue.removeFirst()
            if (!result.add(name)) continue
            val meta = classes[name] ?: continue
            meta.superName?.let { queue += it }
            meta.interfaces.forEach { queue += it }
        }
        return result.toList()
    }

    private fun isGenericAnti(ref: MethodRef): Boolean {
        val p = ref.paramTypes
        return ref.returnType == "V" &&
            !ref.methodName.startsWith("<") &&
            p.size == 6 &&
            p[0] == "Ljava/lang/String;" &&
            p[1] == "J" &&
            p[2].startsWith("L") &&
            p[2].endsWith(";") &&
            p[3] == "Ljava/lang/String;" &&
            p[4] == "Ljava/lang/String;" &&
            p[5] == "Ljava/lang/String;"
    }

    private fun isInsertCandidate(ref: MethodRef): Boolean {
        val p = ref.paramTypes
        return ref.returnType == "J" &&
            !ref.methodName.startsWith("<") &&
            ref.className.startsWith("com.tencent.mm.") &&
            p.size == 3 &&
            p[0].startsWith("L") &&
            p[1] == "Z" &&
            p[2] == "Z"
    }
}

private data class ClassDefInfo(
    val name: String,
    val superName: String?,
    val interfaces: List<String>,
    val classDataOff: Int,
)

private class DexParser(private val data: ByteArray) {
    private val stringIdsSize: Int
    private val stringIdsOff: Int
    private val typeIdsOff: Int
    private val protoIdsOff: Int
    private val fieldIdsSize: Int
    private val fieldIdsOff: Int
    private val methodIdsOff: Int
    private val methodIdsSize: Int
    private val classDefsSize: Int
    private val classDefsOff: Int

    private val strings = HashMap<Int, String>()
    private val types = HashMap<Int, String>()
    private val protos = HashMap<Int, Proto>()

    private data class Proto(val returnType: String, val params: List<String>)

    init {
        require(data.size >= 112) { "dex 文件过短" }
        require(data[0] == 'd'.code.toByte() && data[1] == 'e'.code.toByte() &&
            data[2] == 'x'.code.toByte() && data[3] == '\n'.code.toByte()) { "不是 dex 文件" }
        stringIdsSize = u4(56)
        stringIdsOff = u4(60)
        typeIdsOff = u4(68)
        protoIdsOff = u4(76)
        fieldIdsSize = u4(80)
        fieldIdsOff = u4(84)
        methodIdsSize = u4(88)
        methodIdsOff = u4(92)
        classDefsSize = u4(96)
        classDefsOff = u4(100)
    }

    fun classDefs(): List<ClassDefInfo> {
        val result = ArrayList<ClassDefInfo>(classDefsSize)
        for (i in 0 until classDefsSize) {
            val cd = classDefsOff + i * 32
            if (cd + 32 > data.size) break
            val name = typeName(u4(cd)).toJavaClassName() ?: continue
            val superName = u4(cd + 8).let { if (it == 0xFFFFFFFF.toInt()) null else typeName(it).toJavaClassName() }
            val interfaces = ArrayList<String>()
            val io = u4(cd + 12)
            if (io != 0 && io + 4 <= data.size) {
                val count = u4(io)
                if (count in 0..256 && io + 4 + count * 2 <= data.size) {
                    for (k in 0 until count) {
                        typeName(u2(io + 4 + k * 2)).toJavaClassName()?.let { interfaces += it }
                    }
                }
            }
            result += ClassDefInfo(name, superName, interfaces, u4(cd + 24))
        }
        return result
    }

    fun forEachDeclaredMethod(classDataOff: Int, block: (MethodRef, Int) -> Unit) {
        var p = classDataOff
        if (p < 0 || p + 4 > data.size) return
        val staticFields = uleb(p).first
        p = uleb(p).second
        val instanceFields = uleb(p).first
        p = uleb(p).second
        val directMethods = uleb(p).first
        p = uleb(p).second
        val virtualMethods = uleb(p).first
        p = uleb(p).second

        repeat(staticFields + instanceFields) {
            p = uleb(p).second
            p = uleb(p).second
        }

        var methodIdx = 0
        repeat(directMethods) {
            val diff = uleb(p).first
            p = uleb(p).second
            methodIdx += diff
            p = uleb(p).second
            val codeOff = uleb(p).first
            p = uleb(p).second
            emitMethod(methodIdx, codeOff, block)
        }

        methodIdx = 0
        repeat(virtualMethods) {
            val diff = uleb(p).first
            p = uleb(p).second
            methodIdx += diff
            p = uleb(p).second
            val codeOff = uleb(p).first
            p = uleb(p).second
            emitMethod(methodIdx, codeOff, block)
        }
    }

    private fun emitMethod(methodIdx: Int, codeOff: Int, block: (MethodRef, Int) -> Unit) {
        if (methodIdx < 0 || methodIdx >= methodIdsSize) return
        val m = method(methodIdx)
        val className = m.className.toJavaClassName() ?: return
        block(MethodRef(className, m.name, m.returnType, m.params), codeOff)
    }

    fun staticBooleanWrites(codeOff: Int, owner: String): List<String> {
        val counts = LinkedHashMap<String, Int>()
        scanCodeSafely(codeOff) { op, i, size, base ->
            if (op == 0x69 && i + 1 < size) {
                val idx = u2(base + (i + 1) * 2)
                val f = fieldById(idx)
                if (f != null && f.owner == owner && f.type == "Ljava/lang/Boolean;") {
                    counts[f.name] = (counts[f.name] ?: 0) + 1
                }
            }
        }
        // 同一个判断方法里可能维护多个缓存字段；写入次数最多的是主缓存，其余一并处理。
        return counts.entries
            .sortedByDescending { it.value }
            .map { it.key }
            .take(3)
    }

    fun collectStrings(codeOff: Int): List<String> {
        val indices = LinkedHashSet<Int>()
        scanCodeSafely(codeOff) { op, i, size, base ->
            if (op == 0x1A && i + 1 < size) {
                indices += u2(base + (i + 1) * 2)
            } else if (op == 0x1B && i + 2 < size) {
                indices += u4(base + (i + 1) * 2)
            }
        }
        return indices.filter { it in 0 until stringIdsSize }.map { string(it) }
    }

    private fun fieldById(idx: Int): FieldRef? {
        if (idx < 0 || idx >= fieldIdsSize) return null
        val base = fieldIdsOff + idx * 8
        if (base + 8 > data.size) return null
        val owner = typeName(u2(base)).toJavaClassName() ?: return null
        val type = typeName(u2(base + 2))
        val name = string(u4(base + 4))
        return FieldRef(owner, type, name)
    }

    fun targetFieldRefs(names: Set<String>): Map<Int, FieldRef> {
        val result = HashMap<Int, FieldRef>()
        if (fieldIdsOff <= 0 || fieldIdsSize <= 0) return result
        for (i in 0 until fieldIdsSize) {
            val base = fieldIdsOff + i * 8
            if (base + 8 > data.size) break
            val nameIdx = u4(base + 4)
            if (nameIdx < 0 || nameIdx >= stringIdsSize) continue
            val name = string(nameIdx)
            if (name !in names) continue
            val owner = typeName(u2(base)).toJavaClassName() ?: continue
            val type = typeName(u2(base + 2))
            result[i] = FieldRef(owner, type, name)
        }
        return result
    }

    fun findStringIndices(predicate: (String) -> Boolean): Set<Int> {
        val result = HashSet<Int>()
        for (i in 0 until stringIdsSize) {
            val s = string(i)
            if (predicate(s)) result += i
        }
        return result
    }

    fun scanCodeFlags(codeOff: Int, tabletIdx: Set<Int>, protocolIdx: Set<Int>): Int {
        if (codeOff <= 0 || codeOff + 16 > data.size) return 0
        val insnsSize = u4(codeOff + 12)
        val base = codeOff + 16
        if (insnsSize <= 0 || base + insnsSize.toLong() * 2 > data.size) return 0
        var flags = 0
        var i = 0
        while (i < insnsSize) {
            val op = u2(base + i * 2) and 0xFF
            if (op == 0x1A && i + 1 < insnsSize) {
                val idx = u2(base + (i + 1) * 2)
                if (idx in tabletIdx) flags = flags or 1
                if (idx in protocolIdx) flags = flags or 2
            } else if (op == 0x1B && i + 2 < insnsSize) {
                val idx = u4(base + (i + 1) * 2)
                if (idx in tabletIdx) flags = flags or 1
                if (idx in protocolIdx) flags = flags or 2
            }
            i += instructionWidth(op)
        }
        return flags
    }

    fun collectDetail(codeOff: Int): CandidateDetail {
        val stringSet = LinkedHashSet<Int>()
        val invokeSet = LinkedHashSet<Int>()
        scanCodeSafely(codeOff) { op, i, size, base ->
            if (op == 0x1A && i + 1 < size) {
                val idx = u2(base + (i + 1) * 2)
                if (idx in 0 until stringIdsSize) stringSet += idx
            } else if (op == 0x1B && i + 2 < size) {
                val idx = u4(base + (i + 1) * 2)
                if (idx in 0 until stringIdsSize) stringSet += idx
            } else if (op in 0x6E..0x78 && i + 1 < size) {
                val idx = u2(base + (i + 1) * 2)
                if (idx in 0 until methodIdsSize) invokeSet += idx
            }
        }
        return CandidateDetail(
            strings = stringSet.map { string(it) },
            invokes = invokeSet.mapNotNull { method(it).toRef() },
        )
    }

    fun collectInvokes(codeOff: Int): List<MethodRef> {
        val invokeSet = LinkedHashSet<Int>()
        scanCodeSafely(codeOff) { op, i, size, base ->
            if (op in 0x6E..0x78 && i + 1 < size) {
                val idx = u2(base + (i + 1) * 2)
                if (idx in 0 until methodIdsSize) invokeSet += idx
            }
        }
        return invokeSet.mapNotNull { method(it).toRef() }
    }

    fun scanFieldOps(codeOff: Int, targets: Map<Int, FieldRef>): FieldOps {
        val iputs = ArrayList<FieldRef>()
        val igets = ArrayList<FieldRef>()
        var iputCount = 0
        var hasBooleanIput = false
        scanCodeSafely(codeOff) { op, i, size, base ->
            if (op in 0x59..0x5F && i + 1 < size) {
                val idx = u2(base + (i + 1) * 2)
                iputCount++
                if (op == 0x5C) hasBooleanIput = true
                targets[idx]?.let { iputs += it }
            } else if (op in 0x52..0x58 && i + 1 < size) {
                val idx = u2(base + (i + 1) * 2)
                targets[idx]?.let { igets += it }
            }
        }
        return FieldOps(iputs, igets, iputCount, hasBooleanIput)
    }

    private inline fun scanCodeSafely(
        codeOff: Int,
        crossinline onUnit: (op: Int, i: Int, size: Int, base: Int) -> Unit,
    ) {
        if (codeOff <= 0 || codeOff + 16 > data.size) return
        val insnsSize = u4(codeOff + 12)
        val base = codeOff + 16
        if (insnsSize <= 0 || base + insnsSize.toLong() * 2 > data.size) return
        var i = 0
        while (i < insnsSize) {
            val op = u2(base + i * 2) and 0xFF
            onUnit(op, i, insnsSize, base)
            val w = instructionWidth(op)
            if (w <= 0) return
            i += w
        }
    }

    private fun method(methodIdx: Int): ResolvedMethod {
        val base = methodIdsOff + methodIdx * 8
        val classIdx = u2(base)
        val protoIdx = u2(base + 2)
        val nameIdx = u4(base + 4)
        val proto = proto(protoIdx)
        return ResolvedMethod(typeName(classIdx), string(nameIdx), proto.returnType, proto.params)
    }

    private data class ResolvedMethod(
        val className: String,
        val name: String,
        val returnType: String,
        val params: List<String>,
    ) {
        fun toRef(): MethodRef? {
            val cn = className.toJavaClassName() ?: return null
            return MethodRef(cn, name, returnType, params)
        }
    }

    private fun proto(idx: Int): Proto {
        protos[idx]?.let { return it }
        val base = protoIdsOff + idx * 12
        val returnTypeIdx = u4(base + 4)
        val paramsOff = u4(base + 8)
        val params = ArrayList<String>()
        if (paramsOff != 0 && paramsOff + 4 <= data.size) {
            val size = u4(paramsOff)
            if (size in 0..256 && paramsOff + 4 + size * 2 <= data.size) {
                for (i in 0 until size) {
                    params += typeName(u2(paramsOff + 4 + i * 2))
                }
            }
        }
        val result = Proto(typeName(returnTypeIdx), params)
        protos[idx] = result
        return result
    }

    private fun typeName(typeIdx: Int): String {
        types[typeIdx]?.let { return it }
        val idx = typeIdsOff + typeIdx * 4
        if (idx + 4 > data.size) return "?"
        val stringIdx = u4(idx)
        val name = if (stringIdx in 0 until stringIdsSize) string(stringIdx) else "?"
        types[typeIdx] = name
        return name
    }

    private fun string(idx: Int): String {
        strings[idx]?.let { return it }
        val idxOff = stringIdsOff + idx * 4
        if (idxOff + 4 > data.size) return ""
        var off = u4(idxOff)
        if (off < 0 || off >= data.size) return ""
        off = uleb(off).second
        val builder = StringBuilder()
        while (off < data.size) {
            val a = u1(off)
            if (a == 0) break
            when {
                a < 0x80 -> {
                    builder.append(a.toChar())
                    off += 1
                }
                (a and 0xE0) == 0xC0 && off + 1 < data.size -> {
                    val b = u1(off + 1)
                    builder.append((((a and 0x1F) shl 6) or (b and 0x3F)).toChar())
                    off += 2
                }
                (a and 0xF0) == 0xE0 && off + 2 < data.size -> {
                    val b = u1(off + 1)
                    val c = u1(off + 2)
                    builder.append(
                        (((a and 0x0F) shl 12) or ((b and 0x3F) shl 6) or (c and 0x3F)).toChar(),
                    )
                    off += 3
                }
                else -> {
                    builder.append('?')
                    off += 1
                }
            }
        }
        val result = builder.toString()
        strings[idx] = result
        return result
    }

    private fun u1(off: Int): Int = if (off in data.indices) data[off].toInt() and 0xFF else 0

    private fun u2(off: Int): Int = u1(off) or (u1(off + 1) shl 8)

    private fun u4(off: Int): Int =
        u1(off) or (u1(off + 1) shl 8) or (u1(off + 2) shl 16) or (u1(off + 3) shl 24)

    private fun uleb(start: Int): Pair<Int, Int> {
        var result = 0
        var shift = 0
        var off = start
        while (off < data.size) {
            val b = u1(off)
            off += 1
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
            if (shift > 28) break
        }
        return result to off
    }

    private fun instructionWidth(op: Int): Int = INSTRUCTION_WIDTH[op]

    private companion object {
        val INSTRUCTION_WIDTH = IntArray(256) { 1 }.apply {
            set(0x02, 2); set(0x03, 3); set(0x05, 2); set(0x06, 3)
            set(0x08, 2); set(0x09, 3)
            set(0x13, 2); set(0x14, 3); set(0x15, 2)
            set(0x16, 2); set(0x17, 3); set(0x18, 5); set(0x19, 2)
            set(0x1A, 2); set(0x1B, 3); set(0x1C, 2)
            set(0x1F, 2); set(0x20, 2); set(0x22, 2); set(0x23, 2)
            set(0x24, 3); set(0x25, 3); set(0x26, 3)
            set(0x29, 2); set(0x2A, 3); set(0x2B, 3); set(0x2C, 3)
            for (i in 0x2D..0x31) set(i, 2)
            for (i in 0x32..0x3D) set(i, 2)
            for (i in 0x44..0x6D) set(i, 2)
            for (i in 0x6E..0x72) set(i, 3)
            for (i in 0x74..0x78) set(i, 3)
            for (i in 0x90..0xAF) set(i, 2)
            for (i in 0xD0..0xE2) set(i, 2)
            set(0xFA, 4); set(0xFB, 4); set(0xFC, 3); set(0xFD, 3)
            set(0xFE, 2); set(0xFF, 2)
        }
    }
}

private fun descriptorToClassName(descriptor: String): String? {
    if (descriptor.length < 3 || !descriptor.startsWith("L") || !descriptor.endsWith(";")) return null
    return descriptor.substring(1, descriptor.length - 1).replace('/', '.')
}

private fun String.toJavaClassName(): String? {
    if (startsWith("L") && endsWith(";")) {
        return substring(1, length - 1).replace('/', '.')
    }
    if (length == 1) return null
    return replace('/', '.')
}
