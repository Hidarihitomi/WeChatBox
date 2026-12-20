package io.github.wechatbox.hook

import android.util.Log
import java.lang.reflect.Constructor
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.util.LinkedHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * 在聊天记录里插入一条微信原生样式的系统提示（type=10000）。
 *
 * 所有类名、方法名均来自 [DexScanner] 运行时扫描得到的 [TipPlan]，不写死混淆名；
 * 微信升级导致缓存签名变化时会自动重新扫描并生成新方案。
 */
internal class RevokeTipInserter(
    private val loader: ClassLoader,
    private val plan: TipPlan,
) {

    data class Original(
        val localId: Long,
        val createTime: Long,
    )

    private val lock = Any()
    private val dedupe = object : LinkedHashMap<String, Boolean>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean =
            size > DEDUPE_LIMIT
    }

    private val executor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "WeChatBox-tip").apply { isDaemon = true }
    }

    @Volatile
    private var resolved = false

    @Volatile
    private var lastResolveLogAt = 0L

    private var storage: Any? = null
    private var queryMethod: Method? = null
    private var insertMethod: Method? = null
    private var messageCtor: Constructor<*>? = null
    private val setters = HashMap<String, Method>()
    private var getMsgIdMethod: Method? = null
    private var getCreateTimeMethod: Method? = null

    /**
     * 在撤回 Hook 线程里只登记任务并立即返回，原消息查询、提示构造和数据库插入都在后台执行。
     */
    fun onIntercepted(
        talker: String?,
        serverId: Long,
        nativeReplacement: String?,
        template: String?,
    ) {
        if (talker.isNullOrEmpty() || serverId == 0L) return
        val key = "${talker.hashCode()}:$serverId"
        synchronized(dedupe) {
            if (dedupe.containsKey(key)) return
            dedupe[key] = true
        }
        try {
            executor.schedule(
                { attemptInsert(talker, serverId, nativeReplacement, template, key, 0) },
                0L,
                TimeUnit.MILLISECONDS,
            )
        } catch (t: Throwable) {
            synchronized(dedupe) { dedupe.remove(key) }
            Log.e(TAG, "提交撤回提示任务失败", t)
        }
    }

    private fun attemptInsert(
        talker: String,
        serverId: Long,
        nativeReplacement: String?,
        template: String?,
        key: String,
        attempt: Int,
    ) {
        if (!ensureResolved()) {
            synchronized(dedupe) { dedupe.remove(key) }
            return
        }
        var failure: Throwable? = null
        try {
            val original = findOriginal(talker, serverId)
            val text = buildNoticeText(nativeReplacement, template)
            val id = insertNotice(talker, original, text)
            if (id > 0) return
            failure = IllegalStateException("撤回提示插入返回 $id")
        } catch (t: Throwable) {
            failure = t
        }
        if (attempt < RETRY_DELAYS_MS.size) {
            try {
                executor.schedule(
                    { attemptInsert(talker, serverId, nativeReplacement, template, key, attempt + 1) },
                    RETRY_DELAYS_MS[attempt],
                    TimeUnit.MILLISECONDS,
                )
                return
            } catch (_: Throwable) {
            }
        }
        synchronized(dedupe) { dedupe.remove(key) }
        Log.e(TAG, "撤回提示插入失败: serverId=$serverId", failure)
    }

    private fun ensureResolved(): Boolean {
        if (resolved) return true
        synchronized(lock) {
            if (resolved) return true
            try {
                var store: Any? = null
                var lastError: Throwable? = null
                for (chain in plan.providerChains) {
                    try {
                        var current: Any? = null
                        for ((index, step) in chain.withIndex()) {
                            val clazz = Class.forName(step.className, false, loader)
                            val method = findMethod(clazz, step.methodName)
                            method.isAccessible = true
                            val receiver = if (index == 0) null else current
                            val next = invokeMethod(method, receiver) ?: error("${step.encode()} 返回 null")
                            current = next
                        }
                        if (current != null) {
                            store = current
                            break
                        }
                    } catch (t: Throwable) {
                        lastError = t
                    }
                }
                if (store == null) throw IllegalStateException("未找到消息存储入口", lastError)

                val storeClass = store.javaClass
                val query = findMethod(storeClass, plan.query.methodName, *paramClasses(plan.query))
                query.isAccessible = true
                val insert = findMethod(storeClass, plan.insert.methodName, *paramClasses(plan.insert))
                insert.isAccessible = true

                val msgClass = Class.forName(plan.messageClass, false, loader)
                val ctor = msgClass.getDeclaredConstructor()
                ctor.isAccessible = true

                val resolvedSetters = HashMap<String, Method>()
                for ((key, ref) in plan.setters) {
                    val method = findMethod(msgClass, ref.methodName, *paramClasses(ref))
                    method.isAccessible = true
                    resolvedSetters[key] = method
                }
                val getterMsgId = findMethod(msgClass, plan.getMsgId)
                getterMsgId.isAccessible = true
                val getterCreateTime = findMethod(msgClass, plan.getCreateTime)
                getterCreateTime.isAccessible = true

                storage = store
                queryMethod = query
                insertMethod = insert
                messageCtor = ctor
                setters.clear()
                setters.putAll(resolvedSetters)
                getMsgIdMethod = getterMsgId
                getCreateTimeMethod = getterCreateTime
                resolved = true
                return true
            } catch (t: Throwable) {
                // 不永久锁定：下次撤回再试；日志做节流，避免刷屏。
                val now = System.currentTimeMillis()
                if (now - lastResolveLogAt > RESOLVE_LOG_INTERVAL_MS) {
                    lastResolveLogAt = now
                    Log.e(TAG, "撤回提示插入器不可用，仅保留原消息", t)
                }
                return false
            }
        }
    }

    private fun findOriginal(talker: String, serverId: Long): Original? {
        return try {
            val msg = invokeMethod(queryMethod!!, storage, talker, serverId) ?: return null
            val localId = (invokeMethod(getMsgIdMethod!!, msg) as? Number)?.toLong() ?: 0L
            if (localId == 0L) return null
            val createTime = (invokeMethod(getCreateTimeMethod!!, msg) as? Number)?.toLong() ?: 0L
            Original(localId, createTime)
        } catch (_: Throwable) {
            null
        }
    }

    private fun insertNotice(talker: String, original: Original?, text: String): Long {
        val msg = messageCtor!!.newInstance()
        invokeSetter("talker", msg, talker)
        invokeSetter("content", msg, text)
        invokeSetter("type", msg, NOTICE_TYPE)
        val originalTime = original?.createTime ?: 0L
        invokeSetter(
            "createTime",
            msg,
            maxOf(System.currentTimeMillis(), originalTime + 1),
        )
        invokeSetter("isSend", msg, 0)
        invokeSetter("status", msg, 6)
        val localId = original?.localId ?: 0L
        invokeSetter("reserved", msg, "wechatbox://recall?localId=$localId")
        return (invokeMethod(insertMethod!!, storage, msg, false, true) as? Number)?.toLong() ?: -1L
    }

    private fun invokeSetter(key: String, receiver: Any, value: Any) {
        val method = setters[key] ?: error("缺少 setter: $key")
        invokeMethod(method, receiver, value)
    }

    private fun invokeMethod(method: Method, receiver: Any?, vararg args: Any?): Any? {
        return try {
            method.invoke(receiver, *args)
        } catch (t: InvocationTargetException) {
            throw (t.cause ?: t)
        }
    }

    private fun findMethod(type: Class<*>, name: String, vararg params: Class<*>): Method {
        var current: Class<*>? = type
        while (current != null) {
            try {
                return current.getDeclaredMethod(name, *params)
            } catch (_: NoSuchMethodException) {
            }
            current = current.superclass
        }
        throw NoSuchMethodException("${type.name}#$name/$params")
    }

    private fun paramClasses(ref: MethodRef): Array<Class<*>> =
        ref.paramTypes.map { descriptorToClass(it) }.toTypedArray()

    private fun descriptorToClass(descriptor: String): Class<*> = when (descriptor) {
        "V" -> Void.TYPE
        "Z" -> Boolean::class.javaPrimitiveType!!
        "B" -> Byte::class.javaPrimitiveType!!
        "S" -> Short::class.javaPrimitiveType!!
        "C" -> Char::class.javaPrimitiveType!!
        "I" -> Int::class.javaPrimitiveType!!
        "J" -> Long::class.javaPrimitiveType!!
        "F" -> Float::class.javaPrimitiveType!!
        "D" -> Double::class.javaPrimitiveType!!
        else -> {
            if (descriptor.startsWith("[")) {
                Class.forName(descriptor.replace('/', '.'), false, loader)
            } else {
                val name = if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
                    descriptor.substring(1, descriptor.length - 1).replace('/', '.')
                } else {
                    descriptor.replace('/', '.')
                }
                Class.forName(name, false, loader)
            }
        }
    }

    private companion object {
        const val TAG = "WeChatBox"
        const val NOTICE_TYPE = 10000
        const val DEDUPE_LIMIT = 512
        const val RESOLVE_LOG_INTERVAL_MS = 60_000L

        /** 插入返回失败或抛异常后的重试间隔；首次为 0 延迟，Hook 返回后立即执行。 */
        val RETRY_DELAYS_MS = longArrayOf(100L, 300L)

        val REVOKE_PHRASES = listOf(
            "撤回了一条消息",
            "撤回一条消息",
            "撤回",
        )

        const val NAME_PLACEHOLDER = "{name}"
        const val DEFAULT_NAME = "对方"

        fun extractName(nativeReplacement: String?): String {
            if (nativeReplacement.isNullOrEmpty()) return DEFAULT_NAME
            for (phrase in REVOKE_PHRASES) {
                val index = nativeReplacement.indexOf(phrase)
                if (index >= 0) {
                    val prefix = nativeReplacement.substring(0, index).trim()
                    return prefix.ifEmpty { DEFAULT_NAME }
                }
            }
            return DEFAULT_NAME
        }

        fun buildNoticeText(nativeReplacement: String?, template: String?): String {
            val name = extractName(nativeReplacement)
            if (!template.isNullOrBlank()) {
                return template.replace(NAME_PLACEHOLDER, name)
            }
            if (nativeReplacement.isNullOrEmpty()) return "${DEFAULT_NAME}尝试撤回了一条消息"
            for (phrase in REVOKE_PHRASES) {
                val index = nativeReplacement.indexOf(phrase)
                if (index >= 0) {
                    return nativeReplacement.substring(0, index) + "尝试撤回了一条消息"
                }
            }
            return "${DEFAULT_NAME}尝试撤回了一条消息"
        }
    }
}
