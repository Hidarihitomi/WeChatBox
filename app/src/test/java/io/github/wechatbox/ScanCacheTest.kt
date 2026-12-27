package io.github.wechatbox

import io.github.wechatbox.hook.MethodRef
import io.github.wechatbox.hook.ScanCache
import io.github.wechatbox.hook.ScanCacheData
import io.github.wechatbox.hook.TipPlan
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ScanCacheTest {
    @get:Rule val folder = TemporaryFolder()
    private val ref = MethodRef("Example", "message", "V", listOf("J"))

    @Test fun cacheRoundTripsWithAndWithoutMessagePlan() {
        val file = folder.newFile()
        val plan = TipPlan(listOf(listOf(ref)), ref, ref, "Message", mapOf("id" to ref), "getId", "getTime")
        for (tip in listOf(null, plan)) {
            val data = ScanCacheData(listOf(ref), tip)
            ScanCache.save(file, "one", data)
            assertEquals(data, ScanCache.load(file, "one"))
            assertNull(ScanCache.load(file, "two"))
        }
    }

    @Test fun ignoresLegacyOrIncompleteCache() {
        val file = folder.newFile()
        file.writeText("""wechatbox_scan
one
0
0
0""")
        assertNull(ScanCache.load(file, "one"))
        ScanCache.save(file, "one", ScanCacheData(emptyList(), null))
        file.writeText(file.readLines().first())
        assertNull(ScanCache.load(file, "one"))
    }
}
