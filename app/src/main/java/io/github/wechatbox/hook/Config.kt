package io.github.wechatbox.hook

object Config {
    const val WECHAT_PACKAGE = "com.tencent.mm"
    const val PREFS_NAME = "wechatbox_config"

    const val KEY_ANTI_REVOKE = "anti_revoke"
    const val KEY_TABLET_MODE = "tablet_mode"
    const val KEY_REVOKE_TIP = "revoke_tip"
    const val KEY_REVOKE_TIP_TEXT = "revoke_tip_text"

    // 配置与扫描缓存都使用固定文件名，不随模块版本更新而变化；
    // 内容需要变化时直接覆盖同一份文件。
    const val CACHE_FILE_NAME = "wechatbox_scan"
}
