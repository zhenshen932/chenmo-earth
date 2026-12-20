-optimizationpasses 5
-allowaccessmodification
-overloadaggressively
-repackageclasses 'a'
-dontwarn android.webkit.**

-keep class com.chenmo.tangping.MainActivity { *; }
-keep class com.chenmo.tangping.CoreNative {
    static native boolean init();
    static native byte[] fetch(java.lang.String);
    static native java.lang.String bridge(java.lang.String, int, java.lang.String);
}
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
