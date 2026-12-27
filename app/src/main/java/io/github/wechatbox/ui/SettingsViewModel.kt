package io.github.wechatbox.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.wechatbox.NoticeTemplate
import io.github.wechatbox.WeChatBoxApp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal sealed interface Connection {
    data object Offline : Connection
    data object Loading : Connection
    data object ReadError : Connection
    data class Ready(val api: Int) : Connection
}

internal data class SettingsState(
    val connection: Connection = Connection.Offline,
    val settings: MessageSettings = MessageSettings(),
    val pending: Change? = null,
    val writeFailed: Boolean = false,
    val editorInitialText: String? = null,
) {
    val enabled get() = connection is Connection.Ready && pending == null
    val canEditTip get() = enabled && settings.antiRevoke && settings.tip
}

internal class SettingsViewModel(
    stores: Flow<SettingsStore?> = WeChatBoxApp.serviceFlow.map { it?.let(::RemoteSettingsStore) },
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val mutableState = MutableStateFlow(SettingsState())
    val state = mutableState.asStateFlow()
    private var store: SettingsStore? = null
    private var operation: Job? = null

    init {
        viewModelScope.launch { stores.collect { bind(it) } }
    }

    fun retry() {
        if (state.value.connection == Connection.ReadError) bind(store)
    }

    private fun bind(next: SettingsStore?) {
        // 断开时取消旧服务的结果投递。编辑框独立保存正在输入的内容。
        operation?.cancel()
        store = next
        mutableState.value = SettingsState(
            connection = if (next == null) Connection.Offline else Connection.Loading,
            editorInitialText = state.value.editorInitialText,
        )
        if (next == null) return
        operation = viewModelScope.launch {
            try {
                val (status, settings) = withContext(io) { Connection.Ready(next.apiVersion) to next.read() }
                mutableState.value = state.value.copy(connection = status, settings = settings)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                mutableState.value = state.value.copy(connection = Connection.ReadError)
            }
        }
    }

    fun openEditor() {
        val current = state.value
        if (current.canEditTip) {
            mutableState.value = current.copy(editorInitialText = current.settings.template, writeFailed = false)
        }
    }

    fun closeEditor() {
        val current = state.value
        if (current.pending == null) {
            mutableState.value = current.copy(editorInitialText = null, writeFailed = false)
        }
    }

    fun save(change: Change) {
        val target = store ?: return
        val current = state.value
        if (!current.enabled) return
        val options = current.settings
        val updated = when (change) {
            is Change.AntiRevoke -> options.copy(antiRevoke = change.enabled)
            is Change.Tip -> {
                if (!options.antiRevoke) return
                options.copy(tip = change.enabled)
            }
            is Change.Template -> {
                if (!current.canEditTip || !NoticeTemplate.fits(change.text)) return
                options.copy(template = change.text)
            }
        }
        if (updated == options) return
        mutableState.value = current.copy(pending = change, writeFailed = false)
        operation = viewModelScope.launch {
            val saved = try {
                withContext(io) { target.write(change) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
            // 界面只展示已确认写入的值。提交失败时允许直接重试。
            mutableState.value = if (saved) {
                current.copy(settings = updated, writeFailed = false, editorInitialText = null)
            } else {
                current.copy(writeFailed = true)
            }
        }
    }
}
