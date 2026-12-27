package io.github.wechatbox.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.itos.coui.button.Button
import com.itos.coui.dialog.CouiDialogAction
import com.itos.coui.dialog.CouiDialogPlacement
import com.itos.coui.dialog.Dialog
import com.itos.coui.effect.couiButtonFeedback
import com.itos.coui.icon.Icon
import com.itos.coui.icons.CouiIcons
import com.itos.coui.input.CouiHapticFeedback
import com.itos.coui.input.performCouiHapticFeedback
import com.itos.coui.layout.CouiPageDefaults
import com.itos.coui.layout.Divider
import com.itos.coui.layout.Group
import com.itos.coui.layout.Item
import com.itos.coui.layout.Scaffold
import com.itos.coui.scroll.couiVerticalScroll
import com.itos.coui.switch.Switch
import com.itos.coui.text.CouiTextKind
import com.itos.coui.text.Text
import com.itos.coui.theme.CouiColor
import com.itos.coui.theme.CouiTheme
import com.itos.coui.topappbar.CollapsingTopAppBar
import com.itos.coui.topappbar.rememberCouiCollapsingAppBarState
import io.github.wechatbox.BuildConfig
import io.github.wechatbox.NoticeTemplate
import io.github.wechatbox.R

@Composable
internal fun ConfigScreen(
    state: SettingsState,
    onSave: (Change) -> Unit,
    onRetry: () -> Unit,
    onOpenEditor: () -> Unit,
    onCloseEditor: () -> Unit,
) {
    val scroll = rememberScrollState()
    val bar = rememberCouiCollapsingAppBarState(scroll)
    var guideOpen by rememberSaveable { mutableStateOf(false) }
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val wide = maxWidth >= 760.dp && LocalDensity.current.fontScale <= 1.4f
        val maxContentWidth = if (wide) 1120.dp else 620.dp
        val placement = if (maxWidth >= 600.dp) CouiDialogPlacement.Center else CouiDialogPlacement.Bottom
        Scaffold(
            modifier = Modifier.nestedScroll(bar.nestedScrollConnection),
            topBar = {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                    CollapsingTopAppBar(
                        modifier = Modifier.widthIn(max = maxContentWidth),
                        title = stringResource(R.string.app_name),
                        state = bar,
                        useCouiBlur = true,
                    )
                }
            },
        ) { insets ->
            val padding = bar.contentPadding(insets, LocalDensity.current)
            Box(
                Modifier.fillMaxSize().consumeWindowInsets(insets)
                    .couiVerticalScroll(scroll).padding(padding).padding(bottom = 24.dp),
                contentAlignment = Alignment.TopCenter,
            ) {
                val content = Modifier.widthIn(max = maxContentWidth).fillMaxWidth()
                if (wide) {
                    Row(content) {
                        Column(Modifier.weight(0.43f)) {
                            ServiceCard(state.connection, onRetry)
                            AboutGroup { guideOpen = true }
                        }
                        Column(Modifier.weight(0.57f)) { MessageGroup(state, onSave, onOpenEditor) }
                    }
                } else {
                    Column(content) {
                        ServiceCard(state.connection, onRetry)
                        MessageGroup(state, onSave, onOpenEditor)
                        AboutGroup { guideOpen = true }
                    }
                }
            }
        }
        if (guideOpen) {
            Dialog(
                title = stringResource(R.string.guide),
                message = stringResource(R.string.guide_text),
                placement = placement,
                onDismissRequest = { guideOpen = false },
                confirmAction = CouiDialogAction(stringResource(R.string.done), { guideOpen = false }),
            )
        }
        if (state.editorInitialText != null) {
            TemplateDialog(state, placement, onCloseEditor, onRetry, onSave)
        }
    }
}

@Composable
private fun ServiceCard(status: Connection, onRetry: () -> Unit) {
    val colors = CouiPageDefaults.themeColors()
    val (title, summary) = when (status) {
        Connection.Offline -> R.string.offline to stringResource(R.string.offline_summary)
        Connection.Loading -> R.string.connecting to stringResource(R.string.connecting_summary)
        Connection.ReadError -> R.string.read_error to stringResource(R.string.read_error_summary)
        is Connection.Ready -> R.string.connected to stringResource(R.string.connected_summary, status.api)
    }
    Group {
        Item(
            modifier = Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
            iconSize = 32.dp,
            icon = {
                val ready = status is Connection.Ready
                Icon(
                    modifier = Modifier.size(32.dp),
                    imageVector = if (ready) CouiIcons.Filled.ShieldCheck else CouiIcons.Outlined.Info,
                    contentDescription = null,
                    tint = when (status) {
                        is Connection.Ready -> colors.accent
                        Connection.Loading -> colors.summary
                        Connection.ReadError, Connection.Offline -> errorColor()
                    },
                )
            },
            title = { Text(text = stringResource(title), kind = CouiTextKind.ItemTitle) },
            summary = { Text(text = summary, kind = CouiTextKind.ItemSummary, color = colors.summary) },
            trailing = {
                if (status == Connection.ReadError) {
                    Button(onClick = onRetry, modifier = Modifier.padding(start = 8.dp)) {
                        Text(text = stringResource(R.string.retry), kind = CouiTextKind.Button)
                    }
                }
            },
        )
    }
}

@Composable
private fun MessageGroup(state: SettingsState, onSave: (Change) -> Unit, onOpenEditor: () -> Unit) {
    val options = state.settings
    val colors = CouiPageDefaults.themeColors()
    Group(title = stringResource(R.string.messages), modifier = Modifier.animateContentSize()) {
        SwitchRow(
            title = stringResource(R.string.anti_revoke),
            summary = stringResource(R.string.anti_revoke_summary),
            checked = options.antiRevoke,
            enabled = state.enabled,
            loading = state.pending is Change.AntiRevoke,
        ) { onSave(Change.AntiRevoke(it)) }
        Divider()
        SwitchRow(
            title = stringResource(R.string.tip),
            summary = stringResource(R.string.tip_summary),
            checked = options.tip,
            enabled = state.enabled && options.antiRevoke,
            loading = state.pending is Change.Tip,
        ) { onSave(Change.Tip(it)) }
        if (options.antiRevoke && options.tip) {
            Divider()
            Item(
                title = { Text(text = stringResource(R.string.template), kind = CouiTextKind.ItemTitle) },
                summary = {
                    Text(
                        text = NoticeTemplate.buildNoticeText(stringResource(R.string.preview_example), options.template),
                        kind = CouiTextKind.ItemSummary,
                        color = colors.summary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                trailing = { NextIcon() },
                onClick = onOpenEditor,
                enabled = state.canEditTip,
            )
        }
    }
    if (state.writeFailed && state.editorInitialText == null) {
        ErrorText(stringResource(R.string.write_error), Modifier.padding(horizontal = 32.dp, vertical = 8.dp))
    }
}

@Composable
private fun SwitchRow(
    title: String,
    summary: String,
    checked: Boolean,
    enabled: Boolean,
    loading: Boolean,
    onChange: (Boolean) -> Unit,
) {
    val colors = CouiPageDefaults.themeColors()
    val view = LocalView.current
    val source = remember { MutableInteractionSource() }
    Item(
        modifier = Modifier.couiButtonFeedback(CouiTheme.isDark, source, enabled, list = true)
            .toggleable(checked, source, null, enabled, Role.Switch) {
                view.performCouiHapticFeedback(CouiHapticFeedback.Switch)
                onChange(it)
            },
        title = {
            Text(text = title, kind = CouiTextKind.ItemTitle, color = if (enabled || loading) colors.title else colors.disabled)
        },
        summary = {
            Text(text = summary, kind = CouiTextKind.ItemSummary, color = if (enabled || loading) colors.summary else colors.disabled)
        },
        trailing = {
            Switch(
                modifier = Modifier.padding(start = 12.dp),
                checked = checked,
                onCheckedChange = null,
                onDragCheckedChange = onChange,
                interactionSource = source,
                enabled = enabled,
                loading = loading,
                loadingDescription = stringResource(R.string.saving),
            )
        },
    )
}

@Composable
private fun AboutGroup(onShowGuide: () -> Unit) {
    Group(title = stringResource(R.string.about)) {
        Item(
            icon = { Icon(painter = painterResource(R.drawable.ic_launcher), tint = Color.Unspecified, contentDescription = null) },
            title = { Text(text = stringResource(R.string.guide), kind = CouiTextKind.ItemTitle) },
            summary = {
                Text(
                    text = stringResource(R.string.about_title, BuildConfig.VERSION_NAME),
                    kind = CouiTextKind.ItemSummary,
                    color = CouiTheme.colorScheme.onSurfaceVariant,
                )
            },
            trailing = { NextIcon() },
            onClick = onShowGuide,
        )
    }
}

@Composable
private fun NextIcon() {
    Icon(
        modifier = Modifier.padding(start = 8.dp).size(16.dp),
        imageVector = CouiIcons.Outlined.Next,
        contentDescription = null,
        tint = CouiTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun errorColor() = if (CouiTheme.isDark) CouiColor.Night.RED else CouiColor.Day.RED

@Composable
internal fun ErrorText(message: String, modifier: Modifier = Modifier) {
    Text(
        text = message,
        kind = CouiTextKind.ItemSummary,
        color = errorColor(),
        modifier = modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}
