package io.github.wechatbox

import org.junit.Assert.*
import org.junit.Test

class NoticeTemplateTest {
    @Test fun previewUsesActualNicknameSubstitution() {
        assertEquals("小林 → 小林", NoticeTemplate.buildNoticeText("小林撤回了一条消息", "{name} → {name}"))
        assertEquals("对方", NoticeTemplate.buildNoticeText(null, "{name}"))
        assertEquals("已撤回", NoticeTemplate.buildNoticeText("小林撤回一条消息", "已撤回"))
    }

    @Test fun blankTemplateUsesOriginalDefault() {
        assertEquals("小林尝试撤回了一条消息", NoticeTemplate.buildNoticeText("小林撤回一条消息", "   "))
        assertEquals("对方尝试撤回了一条消息", NoticeTemplate.buildNoticeText(null, null))
    }

    @Test fun limitCountsCodePoints() {
        val text = "⭐🦊".repeat(60)
        assertEquals(120, NoticeTemplate.length(text))
        assertTrue(NoticeTemplate.fits(text))
        assertFalse(NoticeTemplate.fits(text + "字"))
    }
}
