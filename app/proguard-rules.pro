-dontwarn io.github.libxposed.annotation.**
-adaptresourcefilecontents META-INF/xposed/java_init.list
-keep,allowoptimization,allowobfuscation public class * extends io.github.libxposed.api.XposedModule {
    public <init>();
}

# Keep Xposed entry and module classes reachable through reflection/API 102
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keep class io.github.wechatbox.** { *; }
