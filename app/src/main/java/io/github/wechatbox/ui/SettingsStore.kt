package io.github.wechatbox.ui

import android.annotation.SuppressLint
import io.github.libxposed.service.XposedService
import io.github.wechatbox.WeChatBoxApp
import io.github.wechatbox.hook.Config

internal data class MessageSettings(
    val antiRevoke: Boolean = false,
    val tip: Boolean = true,
    val template: String = "",
)

internal sealed interface Change {
    data class AntiRevoke(val enabled: Boolean) : Change
    data class Tip(val enabled: Boolean) : Change
    data class Template(val text: String) : Change
}

internal interface SettingsStore {
    val apiVersion: Int
    fun read(): MessageSettings
    fun write(change: Change): Boolean
}

internal class RemoteSettingsStore(private val service: XposedService) : SettingsStore {
    private val prefs by lazy { WeChatBoxApp.remotePreferences(service) }
    override val apiVersion get() = service.apiVersion

    override fun read() = MessageSettings(
        antiRevoke = prefs.getBoolean(Config.KEY_ANTI_REVOKE, false),
        tip = prefs.getBoolean(Config.KEY_REVOKE_TIP, true),
        template = prefs.getString(Config.KEY_REVOKE_TIP_TEXT, null).orEmpty(),
    )

    // KTX edit 返回 Unit，必须保留 commit 的成功标记以决定是否关闭弹窗。
    @SuppressLint("UseKtx")
    override fun write(change: Change): Boolean = with(prefs.edit()) {
        when (change) {
            is Change.AntiRevoke -> putBoolean(Config.KEY_ANTI_REVOKE, change.enabled)
            is Change.Tip -> putBoolean(Config.KEY_REVOKE_TIP, change.enabled)
            is Change.Template -> putString(Config.KEY_REVOKE_TIP_TEXT, change.text)
        }
        commit()
    }
}
