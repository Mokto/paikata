import android.webkit.WebSettings;
import android.webkit.WebView;

class View {
    void init(WebView view) {
        // ruleid: java-android-webview-debug
        WebView.setWebContentsDebuggingEnabled(true);
        // ok: java-android-webview-debug
        WebView.setWebContentsDebuggingEnabled(false);
        // ruleid: java-android-webview-mixed-content
        view.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        // ok: java-android-webview-mixed-content
        view.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
    }
}
