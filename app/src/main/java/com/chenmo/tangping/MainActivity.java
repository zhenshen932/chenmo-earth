package com.chenmo.tangping;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;

import java.io.ByteArrayInputStream;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

public class MainActivity extends Activity {
    private static final String VHOST = "app.local";
    private WebView webView;
    private long lastBackMs = 0L;

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Force-disable WebView remote debugging unconditionally
        WebView.setWebContentsDebuggingEnabled(false);

        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_FULLSCREEN,
                WindowManager.LayoutParams.FLAG_FULLSCREEN
        );
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            WindowManager.LayoutParams lp = getWindow().getAttributes();
            lp.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            getWindow().setAttributes(lp);
        }

        // Initialize C++ signature-bound PAK engine (no Java-side signature check!)
        boolean ok = CoreNative.init();

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        setContentView(root);
        applyImmersive();

        if (!ok) {
            return;
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.BLACK);
        webView.setOverScrollMode(View.OVER_SCROLL_NEVER);
        webView.setHorizontalScrollBarEnabled(false);
        webView.setVerticalScrollBarEnabled(false);

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(false);
        ws.setAllowFileAccessFromFileURLs(false);
        ws.setAllowUniversalAccessFromFileURLs(false);
        ws.setGeolocationEnabled(false);
        ws.setSupportZoom(false);
        ws.setBuiltInZoomControls(false);
        ws.setDisplayZoomControls(false);
        ws.setCacheMode(WebSettings.LOAD_NO_CACHE);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        webView.addJavascriptInterface(new BridgeProxy(), "_nB");
        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new ShieldWebClient());

        root.addView(webView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
        ));

        webView.loadUrl("https://" + VHOST + "/index.html");
    }

    private static final class BridgeProxy {
        @JavascriptInterface
        public String x(String token, int op, String arg) {
            return CoreNative.bridge(token, op, arg);
        }
    }

    private static final class ShieldWebClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            Uri u = request.getUrl();
            return !(u != null && "https".equals(u.getScheme()) && VHOST.equals(u.getHost()));
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            Uri uri = request.getUrl();
            if (uri == null) {
                return emptyResponse(404, "Not Found");
            }
            String scheme = uri.getScheme();
            if ("blob".equalsIgnoreCase(scheme) || "data".equalsIgnoreCase(scheme)) {
                return null;
            }
            if (!"https".equalsIgnoreCase(scheme) || !VHOST.equalsIgnoreCase(uri.getHost())) {
                return emptyResponse(404, "Not Found");
            }

            String method = request.getMethod();
            if ("OPTIONS".equalsIgnoreCase(method)) {
                Map<String, String> h = baseHeaders();
                return new WebResourceResponse("text/plain", "UTF-8", 204, "No Content", h,
                        new ByteArrayInputStream(new byte[0]));
            }
            if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                return emptyResponse(405, "Method Not Allowed");
            }

            String path = uri.getPath();
            if (path == null || path.isEmpty() || "/".equals(path)) {
                path = "/index.html";
            }

            byte[] data = CoreNative.fetch(path);
            if (data == null) {
                return emptyResponse(404, "Not Found");
            }

            String mime = guessMime(path);
            String enc = isTextMime(mime) ? "UTF-8" : null;
            Map<String, String> headers = baseHeaders();
            headers.put("Accept-Ranges", "bytes");

            // Support HTTP Range (206 Partial Content) for smooth HTML5 <audio> playback
            Map<String, String> reqHeaders = request.getRequestHeaders();
            String range = null;
            if (reqHeaders != null) {
                for (Map.Entry<String, String> e : reqHeaders.entrySet()) {
                    if ("range".equalsIgnoreCase(e.getKey())) {
                        range = e.getValue();
                        break;
                    }
                }
            }

            if (range != null && range.startsWith("bytes=") && data.length > 0) {
                String spec = range.substring(6).trim();
                int comma = spec.indexOf(',');
                if (comma >= 0) spec = spec.substring(0, comma).trim();
                int dash = spec.indexOf('-');
                if (dash >= 0) {
                    try {
                        String sStart = spec.substring(0, dash).trim();
                        String sEnd = spec.substring(dash + 1).trim();
                        int start = sStart.isEmpty() ? 0 : Integer.parseInt(sStart);
                        int end = sEnd.isEmpty() ? (data.length - 1) : Integer.parseInt(sEnd);
                        if (start < 0) start = 0;
                        if (end >= data.length) end = data.length - 1;
                        if (start <= end) {
                            int len = end - start + 1;
                            headers.put("Content-Range", "bytes " + start + "-" + end + "/" + data.length);
                            headers.put("Content-Length", String.valueOf(len));
                            return new WebResourceResponse(mime, enc, 206, "Partial Content", headers,
                                    new ByteArrayInputStream(data, start, len));
                        }
                    } catch (NumberFormatException ignored) {
                    }
                }
            }

            headers.put("Content-Length", String.valueOf(data.length));
            return new WebResourceResponse(mime, enc, 200, "OK", headers,
                    new ByteArrayInputStream(data));
        }

        private static Map<String, String> baseHeaders() {
            Map<String, String> h = new HashMap<>();
            h.put("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
            h.put("Pragma", "no-cache");
            h.put("Access-Control-Allow-Origin", "https://" + VHOST);
            return h;
        }

        private static WebResourceResponse emptyResponse(int code, String reason) {
            return new WebResourceResponse("text/plain", "UTF-8", code, reason, baseHeaders(),
                    new ByteArrayInputStream(new byte[0]));
        }

        private static boolean isTextMime(String mime) {
            return mime.startsWith("text/") || mime.contains("javascript") || mime.contains("json") || mime.contains("xml");
        }

        private static String guessMime(String path) {
            String p = path.toLowerCase(Locale.ROOT);
            if (p.endsWith(".html") || p.endsWith(".htm")) return "text/html";
            if (p.endsWith(".js") || p.endsWith(".mjs")) return "application/javascript";
            if (p.endsWith(".json") || p.endsWith(".atlas") || p.endsWith(".scene")) return "application/json";
            if (p.endsWith(".css")) return "text/css";
            if (p.endsWith(".png")) return "image/png";
            if (p.endsWith(".jpg") || p.endsWith(".jpeg")) return "image/jpeg";
            if (p.endsWith(".webp")) return "image/webp";
            if (p.endsWith(".gif")) return "image/gif";
            if (p.endsWith(".svg")) return "image/svg+xml";
            if (p.endsWith(".mp3")) return "audio/mpeg";
            if (p.endsWith(".wav")) return "audio/wav";
            if (p.endsWith(".ogg")) return "audio/ogg";
            if (p.endsWith(".m4a")) return "audio/mp4";
            if (p.endsWith(".wasm")) return "application/wasm";
            if (p.endsWith(".xml") || p.endsWith(".fnt")) return "text/xml";
            if (p.endsWith(".txt")) return "text/plain";
            return "application/octet-stream";
        }
    }

    private void applyImmersive() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            getWindow().setDecorFitsSystemWindows(false);
            WindowInsetsController ctrl = getWindow().getInsetsController();
            if (ctrl != null) {
                ctrl.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                ctrl.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            //noinspection deprecation
            getWindow().getDecorView().setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                            | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                            | View.SYSTEM_UI_FLAG_FULLSCREEN
            );
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) applyImmersive();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) {
            webView.onResume();
            webView.resumeTimers();
        }
    }

    @Override
    protected void onPause() {
        if (webView != null) {
            webView.onPause();
            webView.pauseTimers();
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.removeJavascriptInterface("_nB");
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        long now = System.currentTimeMillis();
        if (now - lastBackMs < 1500L) {
            finish();
        } else {
            lastBackMs = now;
        }
    }
}
