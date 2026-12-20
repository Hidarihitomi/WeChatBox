package io.github.wechatbox.ui

import android.content.SharedPreferences
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import com.itos.coui.button.Button
import com.itos.coui.button.CouiButtonStyle
import com.itos.coui.effect.couiButtonFeedback
import com.itos.coui.input.CouiHapticFeedback
import com.itos.coui.input.performCouiHapticFeedback
import com.itos.coui.layout.CouiPageDefaults
import com.itos.coui.layout.Divider
import com.itos.coui.layout.Group
import com.itos.coui.layout.Item
import com.itos.coui.layout.Scaffold
import com.itos.coui.switch.Switch
import com.itos.coui.text.CouiTextKind
import com.itos.coui.text.Text
import com.itos.coui.textfield.TextField
import com.itos.coui.theme.CouiColor
import com.itos.coui.theme.CouiTheme
import com.itos.coui.topappbar.CouiTopAppBarDefaults
import com.itos.coui.topappbar.TopAppBar
import io.github.wechatbox.WeChatBoxApp
import io.github.wechatbox.hook.Config
import io.github.libxposed.service.XposedService

@Composable
fun ConfigScreen(service: XposedService?) {
    var antiRevoke by remember { mutableStateOf(false) }
    var tabletMode by remember { mutableStateOf(false) }
    var revokeTip by remember { mutableStateOf(true) }
    var revokeTipText by remember { mutableStateOf("") }
    var savedTipText by remember { mutableStateOf("") }
    var justSaved by remember { mutableStateOf(false) }
    var prefs by remember { mutableStateOf<SharedPreferences?>(null) }
    val inputSource = remember { MutableInteractionSource() }

    LaunchedEffect(service) {
        val current = service?.let { runCatching { WeChatBoxApp.remotePreferences(it) }.getOrNull() }
        prefs = current
        if (current != null) {
            antiRevoke = runCatching { current.getBoolean(Config.KEY_ANTI_REVOKE, false) }.getOrDefault(false)
            tabletMode = runCatching { current.getBoolean(Config.KEY_TABLET_MODE, false) }.getOrDefault(false)
            revokeTip = runCatching { current.getBoolean(Config.KEY_REVOKE_TIP, true) }.getOrDefault(true)
            val loadedText = runCatching { current.getString(Config.KEY_REVOKE_TIP_TEXT, "") ?: "" }.getOrDefault("")
            revokeTipText = loadedText
            savedTipText = loadedText
        }
    }

    LaunchedEffect(justSaved) {
        if (justSaved) {
            delay(1600)
            justSaved = false
        }
    }

    fun update(key: String, value: Boolean) {
        runCatching {
            prefs?.edit()?.putBoolean(key, value)?.commit()
        }
    }

    fun updateString(key: String, value: String) {
        runCatching {
            prefs?.edit()?.putString(key, value)?.commit()
        }
    }

    val pageColors = CouiPageDefaults.themeColors()
    Scaffold(
        topBar = {
            TopAppBar(
                title = { androidx.compose.foundation.text.BasicText(text = "微信助手", style = com.itos.coui.theme.LocalCouiTextStyle.current) },
                // 透明遮罩 + COUI 原生渐进模糊：列表内容滚入顶栏时可见毛玻璃效果。
                colors = CouiTopAppBarDefaults.colors(backgroundColor = Color.Transparent),
                useCouiBlur = true,
            )
        },
        containerColor = pageColors.background,
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().consumeWindowInsets(innerPadding),
            contentPadding = innerPadding,
            verticalArrangement = Arrangement.spacedBy(0.dp),
        ) {
            item {
                ConnectionStatus(service)
            }

            item {
                Group(title = "消息") {
                    SwitchRow(
                        title = "防撤回",
                        summary = "拦截撤回系统消息，保留撤回前的内容；修改即时生效",
                        checked = antiRevoke,
                        enabled = service != null,
                        onCheckedChange = {
                            antiRevoke = it
                            update(Config.KEY_ANTI_REVOKE, it)
                        },
                    )
                    Divider()
                    SwitchRow(
                        title = "插入撤回提示",
                        summary = "在原消息下方插入“对方尝试撤回了一条消息”的系统提示",
                        checked = revokeTip,
                        enabled = service != null && antiRevoke,
                        onCheckedChange = {
                            revokeTip = it
                            update(Config.KEY_REVOKE_TIP, it)
                        },
                    )
                    if (antiRevoke && revokeTip) {
                        Divider()
                        val inputFocused by inputSource.collectIsFocusedAsState()
                        val inputShape = RoundedCornerShape(16.dp)
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(inputShape)
                                    .background(
                                        if (inputFocused) pageColors.accent.copy(alpha = 0.08f)
                                        else CouiTheme.colorScheme.onSurface.copy(alpha = 0.06f),
                                    )
                                    .border(
                                        width = if (inputFocused) 1.5.dp else 1.dp,
                                        color = if (inputFocused) pageColors.accent
                                        else CouiTheme.colorScheme.onSurface.copy(alpha = 0.18f),
                                        shape = inputShape,
                                    ),
                            ) {
                                TextField(
                                    modifier = Modifier.fillMaxWidth(),
                                    value = revokeTipText,
                                    onValueChange = { input ->
                                        revokeTipText = input.take(TIP_TEXT_MAX_LENGTH)
                                    },
                                    enabled = service != null,
                                    interactionSource = inputSource,
                                    contentPadding = PaddingValues(start = 14.dp, end = 14.dp, top = 10.dp, bottom = 11.dp),
                                    title = "自定义提示文案（可选）",
                                    placeholder = "例如：{name}试图撤回的消息已被拦截",
                                    minLines = 1,
                                    maxLines = 1,
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                NamePlaceholderChip(
                                    enabled = service != null &&
                                        revokeTipText.length + NAME_PLACEHOLDER.length <= TIP_TEXT_MAX_LENGTH,
                                ) {
                                    revokeTipText += NAME_PLACEHOLDER
                                }
                                Text(
                                    text = "点击插入撤回者昵称；留空使用默认文案",
                                    modifier = Modifier.weight(1f).padding(start = 8.dp),
                                    kind = CouiTextKind.ItemSummary,
                                    color = pageColors.summary,
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "${revokeTipText.length}/$TIP_TEXT_MAX_LENGTH",
                                    modifier = Modifier,
                                    kind = CouiTextKind.ItemSummary,
                                    color = pageColors.disabled,
                                )
                                Spacer(modifier = Modifier.weight(1f))
                                Button(
                                    modifier = Modifier.widthIn(min = 80.dp),
                                    onClick = {
                                        updateString(Config.KEY_REVOKE_TIP_TEXT, revokeTipText)
                                        savedTipText = revokeTipText
                                        justSaved = true
                                    },
                                    enabled = service != null && revokeTipText != savedTipText,
                                    style = CouiButtonStyle.Primary,
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp),
                                ) {
                                    Text(
                                        text = if (justSaved) "已保存" else "保存",
                                        kind = CouiTextKind.Button,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            item {
                Group(title = "界面") {
                    SwitchRow(
                        title = "平板模式",
                        summary = "开启平板协同登录；修改即时生效，登录状态可能需重新进入",
                        checked = tabletMode,
                        enabled = service != null,
                        onCheckedChange = {
                            tabletMode = it
                            update(Config.KEY_TABLET_MODE, it)
                        },
                    )
                }
            }

            item {
                Group(title = "说明") {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "防撤回通过匹配微信处理撤回消息的方法并跳过其执行，可选择在聊天中插入一条本地系统提示。",
                            kind = CouiTextKind.ItemSummary,
                            color = pageColors.summary,
                        )
                        Text(
                            text = "平板模式通过定位微信判断平板环境的方法并返回真，仅用于开启平板协同登录。",
                            kind = CouiTextKind.ItemSummary,
                            color = pageColors.summary,
                        )
                        Text(
                            text = "所有目标类名均在微信启动时从 DEX 动态定位，不依赖固定混淆名。首次开启微信可能稍慢，之后会使用缓存。",
                            kind = CouiTextKind.ItemSummary,
                            color = pageColors.summary,
                        )
                    }
                }
            }

            item {
                Text(
                    text = "模块版本 1.2 · 需要 LSPosed 与 libxposed API 102",
                    modifier = Modifier.fillMaxWidth().padding(start = 32.dp, end = 32.dp, top = 16.dp, bottom = 24.dp),
                    kind = CouiTextKind.GroupFooter,
                    color = pageColors.summary,
                )
            }
        }
    }
}

@Composable
private fun SwitchRow(
    title: String,
    summary: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    val colors = CouiPageDefaults.themeColors()
    val view = LocalView.current
    val source = remember { MutableInteractionSource() }
    val interactive = enabled
    Item(
        modifier = Modifier
            .couiButtonFeedback(CouiTheme.isDark, source, interactive, list = true)
            .toggleable(
                value = checked,
                interactionSource = source,
                indication = null,
                enabled = interactive,
                role = Role.Switch,
            ) { target ->
                view.performCouiHapticFeedback(CouiHapticFeedback.Switch)
                onCheckedChange(target)
            },
        title = {
            Text(
                text = title,
                kind = CouiTextKind.ItemTitle,
                color = if (interactive) colors.title else colors.disabled,
            )
        },
        summary = {
            Text(
                text = summary,
                kind = CouiTextKind.ItemSummary,
                color = if (interactive) colors.summary else colors.disabled,
            )
        },
        trailing = {
            Switch(
                checked = checked,
                onCheckedChange = null,
                onDragCheckedChange = onCheckedChange,
                interactionSource = source,
                enabled = enabled,
            )
        },
    )
}

private const val NAME_PLACEHOLDER = "{name}"
private const val TIP_TEXT_MAX_LENGTH = 120

/** 可点击的 {name} 占位符，点一下把 {name} 追加到提示文案末尾。 */
@Composable
private fun NamePlaceholderChip(
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val colors = CouiPageDefaults.themeColors()
    val view = LocalView.current
    val source = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .couiButtonFeedback(CouiTheme.isDark, source, enabled, list = false)
            .clip(RoundedCornerShape(8.dp))
            .background(colors.accent.copy(alpha = if (enabled) 0.12f else 0.06f))
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
            ) {
                view.performCouiHapticFeedback(CouiHapticFeedback.Switch)
                onClick()
            }
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        Text(
            text = NAME_PLACEHOLDER,
            kind = CouiTextKind.ItemSummary,
            color = if (enabled) colors.accent else colors.disabled,
        )
    }
}

@Composable
private fun ConnectionStatus(service: XposedService?) {
    val connected = service != null
    val colors = CouiPageDefaults.themeColors()
    val statusColor: Color = when {
        connected -> colors.accent
        CouiTheme.isDark -> CouiColor.Night.RED
        else -> CouiColor.Day.RED
    }
    Group {
        Item(
            title = {
                Text(
                    text = if (connected) "已连接 LSPosed 服务" else "未连接 LSPosed 服务",
                    kind = CouiTextKind.ItemTitle,
                    color = statusColor,
                )
            },
            summary = {
                Text(
                    text = if (connected) {
                        "API ${service?.apiVersion} · 设置会同步到微信进程"
                    } else {
                        "请在 LSPosed 中启用本模块并确认微信已勾选作用域，然后重新打开本页面"
                    },
                    kind = CouiTextKind.ItemSummary,
                    color = colors.summary,
                )
            },
            trailing = {
                Box(
                    modifier = Modifier
                        .padding(start = 12.dp)
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(statusColor),
                )
            },
        )
    }
}
