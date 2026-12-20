package io.github.wechatbox.hook

import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.annotation.RequiresApi
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface
import java.util.concurrent.ConcurrentHashMap

class WeChatModule : XposedModule() {

    private val hookedKeys = ConcurrentHashMap.newKeySet<String>()

    private data class HookSettings(
        val antiRevoke: Boolean = false,
        val tabletMode: Boolean = false,
        val revokeTip: Boolean = true,
        val revokeTipTemplate: String = "",
    )

    @Volatile
    private var settings = HookSettings()

    private val settingsLock = Any()

    // SharedPreferences 只弱引用监听器，必须在模块生命周期内持有强引用。
    private var preferences: SharedPreferences? = null

    private val preferenceListener =
        SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> refreshSettings() }

    private var moduleProcessName: String? = null

    private val bindingLock = Any()

    @Volatile
    private var businessBound = false

    private var cachedAntiRefs: List<MethodRef> = emptyList()
    private var cachedTabletRefs: List<TabletTarget> = emptyList()
    private var cachedTipPlan: TipPlan? = null

    @Volatile
    private var tabletCacheFields: List<Pair<String, String>> = emptyList()

    @Volatile
    private var runtimeClassLoader: ClassLoader? = null

    override fun onModuleLoaded(param: XposedModuleInterface.ModuleLoadedParam) {
        moduleProcessName = param.processName
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    override fun onPackageLoaded(param: XposedModuleInterface.PackageLoadedParam) {
        if (param.packageName != Config.WECHAT_PACKAGE) return

        val processName = moduleProcessName
            ?: runCatching { Application.getProcessName() }.getOrNull()
        if (processName != Config.WECHAT_PACKAGE) return

        try {
            startSettings()

            // 此阶段的 defaultClassLoader 是安装包早期的 PathClassLoader。
            // 微信启动后会换成 Tinker 的 DelegateLastClassLoader 来加载热补丁类，
            // 直接在这里 Hook 只会命中旧类，运行时不会触发，因此先完成扫描，等
            // Application.attach 之后再按实际运行时 ClassLoader 安装 Hook。
            val appInfo = param.applicationInfo
            val scanPaths = scanSources(appInfo)
            val scanSig = buildString {
                // 签名只取决于扫描来源（路径、大小、修改时间），不含模块版本号，
                // 模块更新后继续复用已有缓存；微信升级或热更新后自动失效并覆盖同一文件。
                for (path in scanPaths) {
                    val file = java.io.File(path)
                    append('|').append(path)
                        .append(':').append(file.length())
                        .append(':').append(file.lastModified())
                }
            }
            val cacheFile = java.io.File(appInfo.dataDir, "files/${Config.CACHE_FILE_NAME}")

            var antiRefs: List<MethodRef> = emptyList()
            var tabletRefs: List<TabletTarget> = emptyList()
            var tipPlan: TipPlan? = null

            val cached = ScanCache.load(cacheFile, scanSig)
            if (cached != null) {
                antiRefs = cached.antiRevoke
                tabletRefs = cached.tablet
                tipPlan = cached.tipPlan
            } else {
                // 仅记录当前已开启功能相关的扫描日志，关闭的功能不输出候选/方案日志。
                val logSnapshot = settings
                val result = DexScanner.scan(scanPaths) { message ->
                    if (shouldLogScan(message, logSnapshot)) {
                        log(Log.DEBUG, TAG, message)
                    }
                }
                antiRefs = result.antiRevoke
                tabletRefs = result.tablet
                tipPlan = result.tipPlan
                ScanCache.save(
                    cacheFile,
                    scanSig,
                    ScanCacheData(antiRevoke = antiRefs, tablet = tabletRefs, tipPlan = tipPlan),
                )
            }

            cachedAntiRefs = antiRefs
            cachedTabletRefs = tabletRefs
            cachedTipPlan = tipPlan
            // 只汇总已开启功能的结果，全部关闭时不输出扫描日志。
            val currentSettings = settings
            val summaryParts = ArrayList<String>(2)
            if (currentSettings.antiRevoke) summaryParts += "防撤回=${antiRefs.size}"
            if (currentSettings.tabletMode) summaryParts += "平板目标=${tabletRefs.size}"
            if (summaryParts.isNotEmpty()) {
                Log.i(TAG, "扫描完成: ${summaryParts.joinToString(", ")}")
            }
            armRuntimeBinding()
        } catch (t: Throwable) {
            log(Log.ERROR, TAG, "初始化失败", t)
        }
    }

    /**
     * 注册在宿主 Application 就绪后才解析并安装业务 Hook 的触发点。
     * 主触发是 Application.attach，Instrumentation.callApplicationOnCreate 做兜底。
     */
    private fun armRuntimeBinding() {
        var attachHooked = false
        try {
            val attach = Application::class.java.getDeclaredMethod("attach", Context::class.java)
            hook(attach).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    val result = chain.proceed()
                    val app = chain.thisObject as? Application
                    if (app != null) {
                        bindRuntime(app.classLoader)
                    }
                    return result
                }
            })
            attachHooked = true
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "Hook Application.attach 失败，将使用兜底触发点", t)
        }

        try {
            val onCreate = Instrumentation::class.java.getDeclaredMethod(
                "callApplicationOnCreate",
                Application::class.java,
            )
            hook(onCreate).intercept(object : XposedInterface.Hooker {
                override fun intercept(chain: XposedInterface.Chain): Any? {
                    val result = chain.proceed()
                    if (!businessBound) {
                        val app = chain.getArg(0) as? Application
                        if (app != null) {
                            bindRuntime(app.classLoader)
                        }
                    }
                    return result
                }
            })
        } catch (t: Throwable) {
            log(Log.WARN, TAG, "Hook callApplicationOnCreate 失败", t)
        }

        if (!attachHooked) {
            log(Log.WARN, TAG, "Application.attach 触发点不可用")
        }
    }

    private fun bindRuntime(classLoader: ClassLoader) {
        if (businessBound) return
        synchronized(bindingLock) {
            if (businessBound) return
            var installed = 0
            if (cachedAntiRefs.isNotEmpty()) {
                val plan = cachedTipPlan
                val tipInserter = if (plan != null) RevokeTipInserter(classLoader, plan) else null
                if (plan == null) {
                    log(Log.WARN, TAG, "撤回提示方案不可用，仅保留防撤回")
                }
                installed += installAntiRevoke(
                    classLoader,
                    cachedAntiRefs,
                    tipInserter,
                )
            }
            if (cachedTabletRefs.isNotEmpty()) {
                installed += installTabletMode(classLoader, cachedTabletRefs)
            }
            if (installed > 0) {
                runtimeClassLoader = classLoader
                businessBound = true
                applyTabletCache(settings.tabletMode)
            } else {
                log(
                    Log.ERROR,
                    TAG,
                    "Hook 安装失败：loader=${classLoader.javaClass.name}@${loaderId(classLoader)}",
                )
            }
        }
    }

    private fun installAntiRevoke(
        classLoader: ClassLoader,
        refs: List<MethodRef>,
        tipInserter: RevokeTipInserter?,
    ): Int {
        var installed = 0
        for (ref in refs) {
            val key = "anti:${loaderId(classLoader)}:${ref.className}#${ref.methodName}#${ref.paramTypes.joinToString(",")}"
            if (!hookedKeys.add(key)) {
                installed++
                continue
            }
            try {
                val method = resolveMethod(classLoader, ref)
                hook(method).intercept(object : XposedInterface.Hooker {
                    override fun intercept(chain: XposedInterface.Chain): Any? {
                        val current = settings
                        if (current.antiRevoke) {
                            if (current.revokeTip && tipInserter != null) {
                                try {
                                    val talker = chain.getArg(0) as? String
                                    val serverId = (chain.getArg(1) as? Number)?.toLong() ?: 0L
                                    val replacement = chain.getArg(3) as? String
                                    tipInserter.onIntercepted(
                                        talker,
                                        serverId,
                                        replacement,
                                        current.revokeTipTemplate,
                                    )
                                } catch (t: Throwable) {
                                    log(Log.ERROR, TAG, "准备撤回提示失败", t)
                                }
                            }
                            return null
                        }
                        return chain.proceed()
                    }
                })
                installed++
            } catch (t: Throwable) {
                hookedKeys.remove(key)
                log(Log.ERROR, TAG, "Hook 防撤回失败: ${ref.className}.${ref.methodName}", t)
            }
        }
        return installed
    }

    private fun installTabletMode(
        classLoader: ClassLoader,
        refs: List<TabletTarget>,
    ): Int {
        var installed = 0
        val cacheFields = ArrayList<Pair<String, String>>()
        for (target in refs) {
            val ref = target.method
            val key = "tablet:${loaderId(classLoader)}:${ref.className}#${ref.methodName}#${ref.paramTypes.joinToString(",")}"
            if (!hookedKeys.add(key)) {
                installed++
                target.cacheFields.forEach { cacheFields += ref.className to it }
                continue
            }
            try {
                val method = resolveMethodWithFallback(classLoader, ref)
                val enabledResult: Any = when (ref.returnType) {
                    "Z" -> true
                    "Ljava/lang/Boolean;" -> java.lang.Boolean.TRUE
                    else -> true
                }
                hook(method).intercept(object : XposedInterface.Hooker {
                    override fun intercept(chain: XposedInterface.Chain): Any? {
                        if (settings.tabletMode) {
                            return enabledResult
                        }
                        return chain.proceed()
                    }
                })
                installed++
                target.cacheFields.forEach { cacheFields += ref.className to it }
                Log.i(
                    TAG,
                    "平板模式 Hook 已安装: ${ref.className}.${ref.methodName}(" +
                        "${ref.paramTypes.joinToString(",")})${ref.returnType}, cacheFields=${target.cacheFields}",
                )
            } catch (t: Throwable) {
                hookedKeys.remove(key)
                Log.e(TAG, "Hook 平板模式失败: ${ref.className}.${ref.methodName}", t)
                log(Log.ERROR, TAG, "Hook 平板模式失败: ${ref.className}.${ref.methodName}", t)
            }
        }
        if (cacheFields.isNotEmpty()) {
            tabletCacheFields = cacheFields.distinct()
        }
        return installed
    }

    /**
     * 微信会把平板环境判断结果缓存在静态 Boolean 字段里（如 vk.g），
     * 之后的调用直接读取缓存而不再进入被 Hook 的方法。
     * 开启时写入 TRUE；关闭时清空缓存，让微信按正常逻辑重新计算。
     */
    private fun applyTabletCache(enabled: Boolean) {
        val fields = tabletCacheFields
        if (fields.isEmpty()) return
        val loaders = candidateClassLoaders(runtimeClassLoader)
        if (loaders.isEmpty()) return
        for ((className, fieldName) in fields) {
            try {
                val clazz = loadClass(className, loaders)
                    ?: throw ClassNotFoundException(className)
                val field = clazz.getDeclaredField(fieldName)
                if (!java.lang.reflect.Modifier.isStatic(field.modifiers)) continue
                if (field.type != java.lang.Boolean::class.java) continue
                field.isAccessible = true
                field.set(null, if (enabled) java.lang.Boolean.TRUE else null)
            } catch (t: Throwable) {
                Log.w(TAG, "更新平板缓存失败: $className#$fieldName", t)
            }
        }
    }

    /**
     * 不同微信版本可能由 Tinker、插件或独立 ClassLoader 加载平板相关类。
     * 依次尝试宿主 ClassLoader、线程上下文 ClassLoader 和系统 ClassLoader。
     */
    private fun candidateClassLoaders(primary: ClassLoader?): List<ClassLoader> {
        val result = ArrayList<ClassLoader>(3)
        primary?.let { result += it }
        Thread.currentThread().contextClassLoader?.let { if (it !in result) result += it }
        ClassLoader.getSystemClassLoader()?.let { if (it !in result) result += it }
        return result
    }

    private fun loadClass(className: String, loaders: List<ClassLoader>): Class<*>? {
        for (loader in loaders) {
            try {
                return Class.forName(className, false, loader)
            } catch (_: Throwable) {
            }
        }
        return null
    }

    private fun resolveMethodWithFallback(
        primary: ClassLoader,
        ref: MethodRef,
    ): java.lang.reflect.Method {
        var last: Throwable? = null
        for (loader in candidateClassLoaders(primary)) {
            try {
                return resolveMethod(loader, ref)
            } catch (t: Throwable) {
                last = t
            }
        }
        throw last ?: ClassNotFoundException(ref.className)
    }

    private fun resolveMethod(classLoader: ClassLoader, ref: MethodRef): java.lang.reflect.Method {
        val clazz = Class.forName(ref.className, false, classLoader)
        val paramClasses = ref.paramTypes.map { descriptorToClass(it, classLoader) }.toTypedArray()
        return clazz.getDeclaredMethod(ref.methodName, *paramClasses)
    }

    private fun descriptorToClass(descriptor: String, classLoader: ClassLoader): Class<*> = when {
        descriptor.startsWith("[") -> {
            val component = descriptorToClass(descriptor.substring(1), classLoader)
            java.lang.reflect.Array.newInstance(component, 0).javaClass
        }
        else -> when (descriptor) {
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
                val name = if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
                    descriptor.substring(1, descriptor.length - 1).replace('/', '.')
                } else {
                    descriptor.replace('/', '.')
                }
                Class.forName(name, false, classLoader)
            }
        }
    }

    private fun loaderId(loader: ClassLoader): String =
        Integer.toHexString(System.identityHashCode(loader))

    /**
     * 与 noCos 相同：注册 SharedPreferences 变更监听，模块界面写入后主进程事件驱动刷新快照。
     * Hook 回调只读进程内 snapshot，不做轮询、不在每次调用时跨进程读取配置。
     */
    private fun startSettings() {
        synchronized(settingsLock) {
            if (preferences != null) return
            val source = try {
                getRemotePreferences(Config.PREFS_NAME)
            } catch (_: Throwable) {
                return
            }
            preferences = source
            try {
                source.registerOnSharedPreferenceChangeListener(preferenceListener)
            } catch (_: Throwable) {
            }
            refreshSettingsLocked()
        }
    }

    private fun refreshSettings() {
        synchronized(settingsLock) { refreshSettingsLocked() }
    }

    private fun refreshSettingsLocked() {
        val source = preferences ?: return
        val updated = try {
            HookSettings(
                antiRevoke = source.getBoolean(Config.KEY_ANTI_REVOKE, false),
                tabletMode = source.getBoolean(Config.KEY_TABLET_MODE, false),
                revokeTip = source.getBoolean(Config.KEY_REVOKE_TIP, true),
                revokeTipTemplate = source.getString(Config.KEY_REVOKE_TIP_TEXT, "") ?: "",
            )
        } catch (_: Throwable) {
            return
        }
        if (updated != settings) {
            settings = updated
            applyTabletCache(updated.tabletMode)
        }
    }

    /**
     * 基础 APK + split APK + 当前生效的 Tinker 补丁合并包。
     * patch-*.apk 里的 classes*.dex 是 Tinker 私有 DXDIFF 差量格式，不是可解析的 DEX；
     * 运行时 DelegateLastClassLoader 实际加载的是 patch-XXX/dex/tinker_class*.apk
     * （Tinker 合并后的标准 DEX）。只扫描后者，既支持热修复替换过混淆类/方法的情况，
     * 也避免把不可解析的 DXDIFF 文件交给解析器。
     */
    private fun scanSources(appInfo: ApplicationInfo): List<String> {
        val paths = LinkedHashSet<String>()
        if (appInfo.sourceDir.isNotBlank()) paths += appInfo.sourceDir
        appInfo.splitSourceDirs?.filter { it.isNotBlank() }?.let { paths += it }

        for (rootName in listOf("tinker", "files/tinker")) {
            val tinkerDir = java.io.File(appInfo.dataDir, rootName)
            val patchDir = runCatching {
                tinkerDir.listFiles { file -> file.isDirectory && file.name.startsWith("patch-") }
                    ?.maxByOrNull { it.lastModified() }
            }.getOrNull() ?: continue
            val dexDir = java.io.File(patchDir, "dex")
            val merged = runCatching {
                dexDir.listFiles { file ->
                    file.isFile && file.name.startsWith("tinker_") && file.name.endsWith(".apk")
                }?.sortedBy { it.name }
            }.getOrNull().orEmpty()
            merged.forEach { paths += it.absolutePath }
        }
        return paths.toList()
    }

    /**
     * 扫描过程日志按功能开关过滤：关闭的功能不输出其候选/方案日志。
     * 读取或解析失败等异常日志始终保留。
     */
    private fun shouldLogScan(message: String, current: HookSettings): Boolean = when {
        message.startsWith("平板候选") -> current.tabletMode
        message.startsWith("防撤回") -> current.antiRevoke
        message.startsWith("撤回提示") || message.startsWith("解析消息实体") ||
            message.startsWith("消息字段") || message.startsWith("读取消息实体") ->
            current.antiRevoke && current.revokeTip
        else -> true
    }

    private companion object {
        const val TAG = "WeChatBox"
    }
}
