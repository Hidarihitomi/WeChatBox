package io.github.wechatbox.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SettingsViewModelTest {
    private val main = StandardTestDispatcher()
    private val io = StandardTestDispatcher()
    private val stores = MutableStateFlow<SettingsStore?>(null)
    private lateinit var model: SettingsViewModel
    private val state get() = model.state.value

    private class FakeStore(private val initial: MessageSettings) : SettingsStore {
        override val apiVersion = 102
        val writes = mutableListOf<Change>()
        var readable = true
        var writable = true
        var throwOnWrite = false
        override fun read(): MessageSettings {
            check(readable)
            return initial
        }
        override fun write(change: Change): Boolean {
            writes += change
            check(!throwOnWrite)
            return writable
        }
    }

    @Before fun start() {
        Dispatchers.setMain(main)
        model = SettingsViewModel(stores, io)
        drain()
    }

    @After fun finish() = Dispatchers.resetMain()

    private fun drain() {
        main.scheduler.runCurrent()
        io.scheduler.runCurrent()
        main.scheduler.runCurrent()
    }

    private fun connect(settings: MessageSettings = MessageSettings()): FakeStore {
        val store = FakeStore(settings)
        stores.value = store
        drain()
        return store
    }

    @Test fun disconnectedAndUnreadableSettingsDoNotPermitWrites() {
        assertEquals(Connection.Offline, state.connection)
        assertFalse(state.enabled)
        val remote = FakeStore(MessageSettings(antiRevoke = true)).apply { readable = false }
        stores.value = remote
        main.scheduler.runCurrent()
        assertEquals(Connection.Loading, state.connection)
        drain()
        assertEquals(Connection.ReadError, state.connection)
        model.save(Change.AntiRevoke(true))
        drain()
        assertTrue(remote.writes.isEmpty())
        remote.readable = true
        model.retry()
        drain()
        assertEquals(Connection.Ready(102), state.connection)
        assertTrue(state.canEditTip)
    }

    @Test fun onlyOneWriteIsInFlightAndStateChangesAfterCommit() {
        val remote = connect()
        model.save(Change.AntiRevoke(true))
        model.save(Change.AntiRevoke(true))
        assertFalse(state.enabled)
        assertFalse(state.settings.antiRevoke)
        drain()
        assertTrue(state.settings.antiRevoke)
        assertEquals(listOf(Change.AntiRevoke(true)), remote.writes)
        assertNull(state.pending)
    }

    @Test fun dependentOptionsRespectTheirParent() {
        val remote = connect()
        model.save(Change.Tip(false))
        model.openEditor()
        assertNull(state.editorInitialText)
        assertTrue(remote.writes.isEmpty())
        model.save(Change.AntiRevoke(true))
        drain()
        model.save(Change.Tip(false))
        drain()
        model.save(Change.Template("hidden"))
        drain()
        assertEquals(2, remote.writes.size)
        assertFalse(state.canEditTip)
        assertTrue(state.settings.template.isEmpty())
    }

    @Test fun rejectedWriteDoesNotShowFalseSuccess() {
        val remote = connect()
        remote.writable = false
        model.save(Change.AntiRevoke(true))
        drain()
        assertTrue(state.writeFailed)
        assertFalse(state.settings.antiRevoke)
        assertTrue(state.enabled)
        remote.writable = true
        model.save(Change.AntiRevoke(true))
        drain()
        assertTrue(state.settings.antiRevoke)
        assertFalse(state.writeFailed)
    }

    @Test fun editorRemainsOpenOnFailureAndClosesAfterRetry() {
        val remote = connect(MessageSettings(antiRevoke = true, template = "旧文案"))
        model.openEditor()
        remote.throwOnWrite = true
        model.save(Change.Template("新文案"))
        drain()
        assertTrue(state.writeFailed)
        assertEquals("旧文案", state.editorInitialText)
        assertEquals("旧文案", state.settings.template)
        remote.throwOnWrite = false
        model.save(Change.Template("新文案"))
        drain()
        assertNull(state.editorInitialText)
        assertEquals("新文案", state.settings.template)
    }

    @Test fun losingServicePreservesTheOpenEditorAndRejectsStaleResults() {
        connect(MessageSettings(antiRevoke = true, template = "old"))
        model.openEditor()
        model.save(Change.Template("stale"))
        main.scheduler.runCurrent()
        stores.value = null
        main.scheduler.runCurrent()
        assertNull(state.pending)
        assertFalse(state.enabled)
        assertEquals("old", state.editorInitialText)
        connect(MessageSettings(antiRevoke = true, template = "new"))
        assertEquals("new", state.settings.template)
        model.closeEditor()
        assertNull(state.editorInitialText)
    }

    @Test fun doesNotCommitUnchangedOrOversizeInput() {
        val remote = connect(MessageSettings(antiRevoke = true))
        model.openEditor()
        model.save(Change.Template(""))
        model.save(Change.Template("🦊".repeat(121)))
        drain()
        assertTrue(remote.writes.isEmpty())
        model.save(Change.Template("🦊".repeat(120)))
        drain()
        assertEquals(1, remote.writes.size)
    }
}
