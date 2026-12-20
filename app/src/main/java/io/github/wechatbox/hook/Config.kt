package io.github.wechatbox.hook

object Config {
    const val WECHAT_PACKAGE = "com.tencent.mm"
    const val PREFS_NAME = "wechatbox_config"

    const val KEY_ANTI_REVOKE = "anti_revoke"
    const val KEY_TABLET_MODE = "tablet_mode"
    const val KEY_REVOKE_TIP = "revoke_tip"
    const val KEY_REVOKE_TIP_TEXT = "revoke_tip_text"

    // 扫描规则变化时递增，避免继续使用旧缓存。
    const val SCANNER_VERSION = 4
    const val CACHE_FILE_NAME = "wechatbox_scan.v4"
}
