package page.gauravgrowth.motionshield

import android.app.Activity
import android.content.Context
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewAssetLoader

/**
 * MotionShield Android shell.
 *
 * Platform defenses the browser version cannot provide:
 *  - FLAG_SECURE: screenshots and screen recording are blocked by the OS,
 *    and the app's preview in Recents is blanked. This directly defeats
 *    the "screen + touch recording" attacker at the platform level.
 *  - No INTERNET permission in the manifest: the app cannot exfiltrate
 *    the PIN, taps or coordinates even if the web layer were compromised.
 *  - Assets are served via WebViewAssetLoader over a secure local origin,
 *    so WebCrypto (PBKDF2) and localStorage work; nothing leaves the device.
 *  - External navigation is blocked: the WebView can only ever show the
 *    bundled MotionShield pages.
 */
class MainActivity : Activity() {

    private lateinit var webView: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording and Recents previews.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        val assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true // stores only the salted PIN hash
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.setSupportZoom(false)
            WebView.setWebContentsDebuggingEnabled(false)

            addJavascriptInterface(NativeBridge(this@MainActivity), "MotionShieldNative")

            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView,
                    request: WebResourceRequest
                ): WebResourceResponse? = assetLoader.shouldInterceptRequest(request.url)

                override fun shouldOverrideUrlLoading(
                    view: WebView,
                    request: WebResourceRequest
                ): Boolean {
                    // Only the bundled app origin may ever load.
                    return request.url.host != "appassets.androidplatform.net"
                }
            }
        }
        setContentView(webView)
        webView.loadUrl("https://appassets.androidplatform.net/assets/www/index.html")
    }

    override fun onPause() {
        super.onPause()
        // The web layer also wipes entry on visibilitychange; belt and braces.
        if (::webView.isInitialized) {
            webView.evaluateJavascript(
                "document.dispatchEvent(new Event('visibilitychange'))", null
            )
        }
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            webView.removeJavascriptInterface("MotionShieldNative")
            webView.destroy()
        }
        super.onDestroy()
    }

    /** Minimal bridge: exposes no secrets, accepts no secrets. */
    class NativeBridge(private val context: Context) {

        @JavascriptInterface
        fun isSecureScreen(): Boolean = true // FLAG_SECURE is set in onCreate

        @JavascriptInterface
        fun platform(): String = "android"

        /** Short haptic tick — a private feedback channel a camera cannot see. */
        @JavascriptInterface
        fun haptic() {
            val vibrator: Vibrator? =
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
                    (context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE)
                        as? VibratorManager)?.defaultVibrator
                } else {
                    @Suppress("DEPRECATION")
                    context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
                }
            vibrator?.vibrate(
                VibrationEffect.createOneShot(25, VibrationEffect.DEFAULT_AMPLITUDE)
            )
        }
    }
}
