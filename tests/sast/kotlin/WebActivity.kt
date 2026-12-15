package com.example

import android.webkit.WebSettings
import android.webkit.WebView

class WebActivity {
    fun configure(view: WebView, debug: Boolean) {
        // ruleid: kotlin-android-webview-debug
        WebView.setWebContentsDebuggingEnabled(true)
        // ok: kotlin-android-webview-debug
        WebView.setWebContentsDebuggingEnabled(debug)

        view.settings.apply {
            // ruleid: kotlin-android-webview-mixed-content
            mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
        }
        // ruleid: kotlin-android-webview-mixed-content
        view.settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
        // ok: kotlin-android-webview-mixed-content
        view.settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
    }
}
