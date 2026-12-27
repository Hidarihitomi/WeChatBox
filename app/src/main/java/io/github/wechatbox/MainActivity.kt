package io.github.wechatbox

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.itos.coui.theme.CouiTheme
import io.github.wechatbox.ui.ConfigScreen
import io.github.wechatbox.ui.SettingsViewModel

class MainActivity : ComponentActivity() {
    private val model by viewModels<SettingsViewModel>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val state by model.state.collectAsStateWithLifecycle()
            CouiTheme {
                ConfigScreen(state, model::save, model::retry, model::openEditor, model::closeEditor)
            }
        }
    }
}
