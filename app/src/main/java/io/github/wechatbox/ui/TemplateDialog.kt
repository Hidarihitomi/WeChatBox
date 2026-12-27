package io.github.wechatbox.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.InputTransformation
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.itos.coui.button.Button
import com.itos.coui.button.CouiButtonStyle
import com.itos.coui.dialog.CouiDialogAction
import com.itos.coui.dialog.CouiDialogDefaults
import com.itos.coui.dialog.CouiDialogPlacement
import com.itos.coui.dialog.Dialog
import com.itos.coui.text.CouiTextKind
import com.itos.coui.text.Text
import com.itos.coui.textfield.UnderlinedTextField
import com.itos.coui.theme.CouiTheme
import io.github.wechatbox.NoticeTemplate
import io.github.wechatbox.R

private val limitInput = InputTransformation {
    if (!NoticeTemplate.fits(asCharSequence())) revertAllChanges()
}

@Composable
internal fun TemplateDialog(
    state: SettingsState,
    placement: CouiDialogPlacement,
    onDismiss: () -> Unit,
    onRetry: () -> Unit,
    onSave: (Change.Template) -> Unit,
) {
    val field = rememberTextFieldState(initialText = requireNotNull(state.editorInitialText))
    val text = field.text.toString()
    val stored = text.ifBlank { "" }
    val busy = state.pending != null
    val retryRead = state.connection == Connection.ReadError
    val canSave = state.canEditTip && stored != state.settings.template && NoticeTemplate.fits(stored)
    val save = { onSave(Change.Template(stored)) }
    val placeholder = NoticeTemplate.NAME_PLACEHOLDER
    val range = field.selection
    val newLength = NoticeTemplate.length(text) - Character.codePointCount(text, range.min, range.max) + placeholder.length
    Dialog(
        title = stringResource(R.string.template),
        placement = placement,
        onDismissRequest = onDismiss,
        confirmAction = CouiDialogAction(
            text = stringResource(when {
                retryRead -> R.string.retry
                busy -> R.string.saving
                else -> R.string.save
            }),
            enabled = canSave || retryRead,
            style = CouiButtonStyle.Primary,
            onClick = if (retryRead) onRetry else save,
        ),
        dismissAction = CouiDialogAction(stringResource(R.string.cancel), onDismiss, enabled = !busy),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = CouiDialogDefaults.contentPadding),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val secondary = CouiTheme.colorScheme.onSurfaceVariant
            Text(text = stringResource(R.string.edit_help), kind = CouiTextKind.ItemSummary, color = secondary)
            UnderlinedTextField(
                modifier = Modifier.fillMaxWidth(),
                state = field,
                autoFocus = true,
                enabled = !busy,
                placeholder = stringResource(R.string.template_hint),
                counter = stringResource(R.string.counter, NoticeTemplate.length(text), NoticeTemplate.LIMIT),
                inputTransformation = limitInput,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                onKeyboardAction = { defaultAction -> if (canSave) save() else defaultAction() },
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = !busy && newLength <= NoticeTemplate.LIMIT,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    onClick = {
                        field.edit {
                            val start = selection.min
                            replace(start, selection.max, placeholder)
                            selection = TextRange(start + placeholder.length)
                        }
                    },
                ) { Text(text = stringResource(R.string.insert_name), kind = CouiTextKind.Button) }
                Button(
                    enabled = !busy && text.isNotEmpty(),
                    onClick = { field.clearText() },
                    style = CouiButtonStyle.Transparent,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                ) { Text(text = stringResource(R.string.reset_template), kind = CouiTextKind.Button) }
            }
            Text(text = stringResource(R.string.preview), kind = CouiTextKind.ItemSummary, color = secondary)
            Text(
                text = NoticeTemplate.buildNoticeText(stringResource(R.string.preview_example), text),
                kind = CouiTextKind.ItemTitle,
            )
            when {
                state.writeFailed -> ErrorText(stringResource(R.string.write_error))
                retryRead -> ErrorText(stringResource(R.string.read_error_summary))
                !busy && !state.canEditTip -> ErrorText(stringResource(R.string.edit_unavailable))
            }
        }
    }
}
