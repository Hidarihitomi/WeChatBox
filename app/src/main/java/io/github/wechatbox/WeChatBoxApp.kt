package io.github.wechatbox

import android.app.Application
import io.github.libxposed.service.XposedService
import io.github.libxposed.service.XposedServiceHelper
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

class WeChatBoxApp : Application(), XposedServiceHelper.OnServiceListener {

    override fun onCreate() {
        super.onCreate()
        XposedServiceHelper.registerListener(this)
    }

    override fun onServiceBind(service: XposedService) {
        serviceFlowInternal.value = service
    }

    override fun onServiceDied(service: XposedService) {
        serviceFlowInternal.compareAndSet(service, null)
    }

    companion object {
        private val serviceFlowInternal = MutableStateFlow<XposedService?>(null)
        val serviceFlow = serviceFlowInternal.asStateFlow()

        fun remotePreferences(service: XposedService): android.content.SharedPreferences =
            service.getRemotePreferences(io.github.wechatbox.hook.Config.PREFS_NAME)
    }
}
