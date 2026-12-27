# 微信助手 · WeChatBox

微信助手是一款基于 libxposed API 102 的微信消息防撤回模块。开启后，收到撤回请求时，原消息会保留在聊天中。你还可以在原消息下方显示一条仅自己可见的提示。

[下载最新版本](https://github.com/Hidarihitomi/WeChatBox/releases/latest) · [反馈问题](https://github.com/Hidarihitomi/WeChatBox/issues)

## 安装与启用

需要 Android 12 或更高版本，以及支持 libxposed API 102 的 LSPosed。

1. 在发布页下载文件名以 `.apk` 结尾的安装包，安装微信助手。
2. 在 LSPosed 中启用微信助手，在作用域中勾选微信（`com.tencent.mm`）。
3. 完全退出并重新打开微信。打开微信助手，确认连接状态后开启「防撤回」。
4. 如需在聊天中标记被撤回的消息，开启「显示撤回提示」。

首次运行或微信更新后，模块会重新扫描微信，启动时间可能稍长。已撤回并从本机删除的消息无法通过本模块恢复。

## 自定义提示

进入「消息」→「提示文案」，点击「插入昵称」可在光标处插入 `{name}`。查看预览后点「保存」，留空保存可恢复默认文案。文案最多 120 个 Unicode 码点。

| 文案设置 | 小林撤回消息时的显示效果 |
| --- | --- |
| 留空 | 小林尝试撤回了一条消息 |
| `{name} 撤回了上面的消息` | 小林 撤回了上面的消息 |
| `此消息已被撤回` | 此消息已被撤回 |

## 常见问题

**设置页提示未连接，怎么办？** 先确认 LSPosed 已启用本模块，并检查微信作用域。重新打开助手后再尝试保存。设置页显示已连接只代表助手已连接框架服务。

**原消息还在，为什么没有提示？** 先检查「显示撤回提示」开关。部分微信版本更新后，模块可能暂时无法定位提示所需的方法，此时仍可保留原消息。反馈问题时请附 Android、微信和框架版本，隐去账号及聊天内容。

## 从源码构建

项目使用 Kotlin、Jetpack Compose 和 COUI-Kit。已验证的本地环境为 JDK 25、Android SDK 37.2 和 Build Tools 37.0.0，Gradle 由仓库内的 Wrapper 提供。

```sh
./gradlew :app:testDebugUnitTest :app:lintDebug
./gradlew :app:assembleRelease
```

未签名的安装包位于 `app/build/outputs/apk/release/app-release-unsigned.apk`。自行构建时请使用自己的签名密钥。应用包名为 `io.github.wechatbox`，覆盖安装需要签名兼容。
