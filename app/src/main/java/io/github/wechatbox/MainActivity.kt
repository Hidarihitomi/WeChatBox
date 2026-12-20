package io.github.wechatbox

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.itos.coui.theme.CouiTheme
import io.github.wechatbox.ui.ConfigScreen

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            val service by WeChatBoxApp.serviceFlow.collectAsState()
            CouiTheme(darkTheme = isSystemInDarkTheme()) {
                ConfigScreen(service)
            }
        }
    }
}
