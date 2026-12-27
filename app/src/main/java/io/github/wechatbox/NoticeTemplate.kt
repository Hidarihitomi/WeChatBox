package io.github.wechatbox

/** 预览与聊天内提示共用同一个模板渲染器。 */
internal object NoticeTemplate {
    const val LIMIT = 120

    fun length(text: CharSequence) = Character.codePointCount(text, 0, text.length)
    fun fits(text: CharSequence) = length(text) <= LIMIT

    private val REVOKE_PHRASES = listOf(
        "撤回了一条消息",
        "撤回一条消息",
        "撤回",
    )

    const val NAME_PLACEHOLDER = "{name}"
    private const val DEFAULT_NAME = "对方"

    private fun extractName(nativeReplacement: String?): String {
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
