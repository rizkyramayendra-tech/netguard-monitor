package com.netguard.monitor;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.DownloadListener;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.util.Enumeration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * NetGuard Monitor - Aplikasi Android Companion.
 *
 * WebView native yang terhubung ke dasbor NetGuard Monitor di laptop
 * (http://<ip-laptop>:8080). Dilengkapi layar setup koneksi LAN,
 * pemindaian ulang otomatis /24, dan antarmuka unduhan DownloadManager.
 */
public class MainActivity extends Activity {

    private static final String PREFS = "netguard_prefs";
    private static final String KEY_SERVER = "server_url";
    private static final String KEY_PROFILE_LOCAL = "profile_local_url";
    private static final String KEY_PROFILE_REMOTE = "profile_remote_url";
    private static final int SERVER_PORT = 8080;
    private static final int SCAN_THREADS = 48;
    private static final int SCAN_TIMEOUT_MS = 350;

    private WebView webView;
    private View setupPanel;
    private TextView statusText;
    private Button connectButton;
    private Button scanButton;
    private EditText urlInput;
    private TextView changeServerFab;
    private final ExecutorService scanExecutor = Executors.newFixedThreadPool(SCAN_THREADS);
    private final AtomicBoolean scanning = new AtomicBoolean(false);

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#090d16"));

        webView = new WebView(this);
        webView.setKeepScreenOn(true); // Layar tidak tidur saat memantau
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setBuiltInZoomControls(false);
        s.setDisplayZoomControls(false);

        webView.setWebViewClient(new DashboardWebViewClient());
        webView.setDownloadListener(new DashboardDownloadListener());
        webView.addJavascriptInterface(new JsBridge(), "NetGuardAndroid");

        root.addView(webView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        changeServerFab = buildChangeServerButton();
        root.addView(changeServerFab);

        setupPanel = buildSetupPanel(root);
        root.addView(setupPanel);

        setContentView(root);

        String saved = getPrefs().getString(KEY_SERVER, "");
        if (!TextUtils.isEmpty(saved)) {
            loadDashboard(saved);
        } else {
            showSetupPanel(true);
        }
    }

    // -----------------------------------------------------------------
    // Layar setup koneksi (Bahasa Indonesia)
    // -----------------------------------------------------------------
    private SharedPreferences getPrefs() {
        return getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private TextView buildChangeServerButton() {
        TextView fab = new TextView(this);
        fab.setText("Ganti Server");
        fab.setTextColor(Color.WHITE);
        fab.setTextSize(12);
        fab.setTypeface(null, android.graphics.Typeface.BOLD);
        fab.setPadding(dp(16), dp(9), dp(16), dp(9));
        // Pill gelap kontras tinggi: tidak pernah tenggelam di Light Mode
        android.graphics.drawable.GradientDrawable gd =
                new android.graphics.drawable.GradientDrawable();
        gd.setColor(Color.parseColor("#0f172a"));
        gd.setStroke(dp(1), Color.parseColor("#334155"));
        gd.setCornerRadius(dp(22));
        fab.setBackground(gd);
        fab.setElevation(dp(6));
        fab.setOnClickListener(v -> showSetupPanel(true));

        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.END);
        lp.setMargins(dp(16), dp(12), dp(16), dp(24));
        fab.setLayoutParams(lp);
        fab.setVisibility(View.GONE);
        return fab;
    }

    private View buildSetupPanel(ViewGroup root) {
        ScrollView scroll = new ScrollView(this);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.setPadding(dp(24), dp(32), dp(24), dp(32));
        box.setBackgroundColor(Color.parseColor("#090d16"));

        // Logo/title blok
        TextView title = new TextView(this);
        title.setText("NetGuard Monitor");
        title.setTextColor(Color.parseColor("#f1f5f9"));
        title.setTextSize(22);
        title.setTypeface(null, android.graphics.Typeface.BOLD);
        box.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Hubungkan ke laptop yang menjalankan NetGuard Monitor");
        subtitle.setTextColor(Color.parseColor("#94a3b8"));
        subtitle.setTextSize(13);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        subLp.setMargins(0, dp(6), 0, dp(20));
        subtitle.setLayoutParams(subLp);
        box.addView(subtitle);

        urlInput = new EditText(this);
        urlInput.setHint("http://192.168.88.x:8080");
        urlInput.setHintTextColor(Color.parseColor("#64748b"));
        urlInput.setTextColor(Color.parseColor("#f1f5f9"));
        urlInput.setTextSize(14);
        urlInput.setSingleLine(true);
        urlInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        urlInput.setPadding(dp(14), dp(12), dp(14), dp(12));
        urlInput.setBackgroundColor(Color.parseColor("#1e293b"));
        LinearLayout.LayoutParams inLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        inLp.setMargins(0, 0, 0, dp(12));
        urlInput.setLayoutParams(inLp);
        box.addView(urlInput);

        // Chip profil tersimpan: Wi-Fi Lokal vs Jarak Jauh (HTTPS/VPN)
        LinearLayout profileRow = new LinearLayout(this);
        profileRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams prLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        prLp.setMargins(0, 0, 0, dp(12));
        profileRow.setLayoutParams(prLp);
        profileRow.addView(buildProfileChip("Wi-Fi Lokal", KEY_PROFILE_LOCAL));
        profileRow.addView(buildProfileChip("Jarak Jauh (HTTPS/VPN)", KEY_PROFILE_REMOTE));
        box.addView(profileRow);

        connectButton = makeButton("Hubungkan", "#2563eb", "#1d4ed8");
        connectButton.setOnClickListener(v -> {
            String url = normalizeUrl(urlInput.getText().toString());
            if (url.isEmpty()) {
                toast("Masukkan alamat server terlebih dahulu");
                return;
            }
            saveAndLoad(url);
        });
        box.addView(connectButton);

        scanButton = makeButton("Scan Ulang Server Wi-Fi", "#0f766e", "#115e59");
        scanButton.setOnClickListener(v -> startLanScan());
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        scanLp.setMargins(0, dp(10), 0, 0);
        scanButton.setLayoutParams(scanLp);
        box.addView(scanButton);

        statusText = new TextView(this);
        statusText.setTextColor(Color.parseColor("#cbd5e1"));
        statusText.setTextSize(12);
        statusText.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stLp.setMargins(0, dp(16), 0, 0);
        statusText.setLayoutParams(stLp);
        statusText.setText("Pastikan HP & laptop berada di jaringan Wi-Fi yang sama.");
        box.addView(statusText);

        scroll.addView(box);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        scroll.setLayoutParams(lp);
        scroll.setVisibility(View.GONE);
        return scroll;
    }

    private Button makeButton(String label, String bg, String pressed) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(Color.WHITE);
        b.setTextSize(14);
        b.setAllCaps(false);
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        b.setBackgroundColor(Color.parseColor(bg));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        b.setLayoutParams(lp);
        return b;
    }

    private TextView buildProfileChip(String label, String prefKey) {
        TextView chip = new TextView(this);
        chip.setText(label);
        chip.setTextColor(Color.parseColor("#94a3b8"));
        chip.setTextSize(12);
        chip.setGravity(Gravity.CENTER);
        chip.setPadding(dp(12), dp(8), dp(12), dp(8));
        chip.setBackgroundColor(Color.parseColor("#1e293b"));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(4), 0, dp(4), 0);
        chip.setLayoutParams(lp);
        chip.setOnClickListener(v -> {
            String saved = getPrefs().getString(prefKey, "");
            if (TextUtils.isEmpty(saved)) {
                toast("Belum ada profil " + label.toLowerCase() + " tersimpan");
                return;
            }
            urlInput.setText(saved);
            toast("Profil dimuat: " + saved);
        });
        return chip;
    }

    // Simpan URL ke slot profil yang sesuai: HTTPS atau Tailscale (100.x)
    // masuk ke "Jarak Jauh"; sisanya (LAN http) ke "Wi-Fi Lokal".
    private void saveProfile(String url) {
        boolean remote = url.startsWith("https://") || url.contains("://100.");
        getPrefs().edit()
                .putString(remote ? KEY_PROFILE_REMOTE : KEY_PROFILE_LOCAL, url)
                .apply();
    }

    private void showSetupPanel(boolean clearInput) {
        if (clearInput && urlInput != null && urlInput.length() == 0) {
            // Prefill tebakan awal: IP HP sendiri tidak berguna; biarkan kosong
        }
        setupPanel.setVisibility(View.VISIBLE);
        changeServerFab.setVisibility(View.GONE);
        urlInput.requestFocus();
    }

    private void hideSetupPanel() {
        setupPanel.setVisibility(View.GONE);
        changeServerFab.setVisibility(View.VISIBLE);
    }

    // -----------------------------------------------------------------
    // Navigasi dashboard
    // -----------------------------------------------------------------
    private String normalizeUrl(String raw) {
        String u = raw == null ? "" : raw.trim();
        if (u.isEmpty()) return "";
        boolean secure = u.startsWith("https://");
        if (!u.startsWith("http://") && !secure) {
            u = "http://" + u;
        }
        // Pastikan ada port; default 8080 — HTTPS (443) tidak disentuh
        try {
            Uri uri = Uri.parse(u);
            String host = uri.getHost();
            if (host == null || host.isEmpty()) return "";
            if (uri.getPort() == -1 && !secure) {
                // Sisipkan port default sebelum path/query/fragment pertama
                int idx = u.indexOf("://");
                int end = u.length();
                for (int i = idx + 3; i < u.length(); i++) {
                    char c = u.charAt(i);
                    if (c == '/' || c == '?' || c == '#') { end = i; break; }
                }
                u = u.substring(0, end) + ":" + SERVER_PORT + u.substring(end);
            }
        } catch (Exception e) {
            return "";
        }
        return u;
    }

    private void saveAndLoad(String url) {
        String norm = normalizeUrl(url);
        if (norm.isEmpty()) {
            toast("Format alamat tidak valid");
            return;
        }
        getPrefs().edit().putString(KEY_SERVER, norm).apply();
        saveProfile(norm);
        loadDashboard(norm);
    }

    private void loadDashboard(String url) {
        setStatus("Menyambung ke " + url + " ...");
        hideSetupPanel();
        webView.loadUrl(url);
    }

    private void setStatus(String msg) {
        runOnUiThread(() -> {
            if (statusText != null) statusText.setText(msg);
            if (setupPanel != null && setupPanel.getVisibility() == View.VISIBLE) {
                // tetap di panel setup
            }
        });
    }

    private void toast(String msg) {
        runOnUiThread(() -> Toast.makeText(this, msg, Toast.LENGTH_LONG).show());
    }

    // -----------------------------------------------------------------
    // Pemindaian LAN /24 port 8080
    // -----------------------------------------------------------------
    private String localIPv4() {
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        return a.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private void startLanScan() {
        if (!scanning.compareAndSet(false, true)) {
            toast("Pemindaian sedang berjalan...");
            return;
        }
        final String localIp = localIPv4();
        if (localIp == null) {
            scanning.set(false);
            setStatus("Tidak dapat membaca alamat IP Wi-Fi perangkat.");
            return;
        }
        final String prefix = localIp.substring(0, localIp.lastIndexOf('.') + 1);
        scanButton.setEnabled(false);
        connectButton.setEnabled(false);
        setStatus("Memindai jaringan " + prefix + "0/24 di port " + SERVER_PORT + " ...");

        final AtomicBoolean found = new AtomicBoolean(false);
        final java.util.concurrent.atomic.AtomicReference<String> foundIp =
                new java.util.concurrent.atomic.AtomicReference<>();

        for (int i = 1; i <= 254 && !found.get(); i++) {
            final String host = prefix + i;
            if (host.equals(localIp)) continue;
            scanExecutor.execute(() -> {
                if (found.get()) return;
                try (Socket sock = new Socket()) {
                    sock.connect(new java.net.InetSocketAddress(host, SERVER_PORT), SCAN_TIMEOUT_MS);
                    if (found.compareAndSet(false, true)) {
                        foundIp.set(host);
                    }
                } catch (Exception ignored) {
                }
            });
        }

        // Batasi waktu tunggu maksimal ~8 detik
        scanExecutor.execute(() -> {
            try {
                TimeUnit.MILLISECONDS.sleep(8000);
            } catch (InterruptedException ignored) {
            }
            runOnUiThread(() -> {
                scanButton.setEnabled(true);
                connectButton.setEnabled(true);
                scanning.set(false);
                String hit = foundIp.get();
                if (hit != null) {
                    String url = "http://" + hit + ":" + SERVER_PORT;
                    urlInput.setText(url);
                    setStatus("Server ditemukan: " + url);
                    saveAndLoad(url);
                } else {
                    setStatus("Server tidak ditemukan. Pastikan NetGuard Monitor berjalan di laptop dan kedua perangkat satu Wi-Fi.");
                }
            });
        });
    }

    // -----------------------------------------------------------------
    // WebView client: error recovery berbahasa Indonesia
    // -----------------------------------------------------------------
    private class DashboardWebViewClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            String url = request.getUrl() != null ? request.getUrl().toString() : "";
            return !(url.startsWith("http://") || url.startsWith("https://") || url.startsWith("about:"));
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request,
                                    WebResourceError error) {
            if (request.isForMainFrame()) {
                showErrorCard();
            }
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            super.onPageFinished(view, url);
            if (url != null && (url.startsWith("http://") || url.startsWith("https://"))) {
                getPrefs().edit().putString(KEY_SERVER, url).apply();
                saveProfile(url);
            }
        }
    }

    private void showErrorCard() {
        String html = "<!DOCTYPE html><html><head>"
                + "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                + "<style>"
                + "body{margin:0;background:#090d16;color:#e2e8f0;font-family:sans-serif;"
                + "display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}"
                + ".card{background:#111a2e;border:1px solid #263248;border-radius:16px;padding:28px;max-width:420px;text-align:center}"
                + "h2{color:#f1f5f9;font-size:17px;margin:0 0 8px}"
                + "p{color:#94a3b8;font-size:13px;line-height:1.6;margin:0 0 20px}"
                + "button{background:#2563eb;color:#fff;border:0;border-radius:10px;padding:12px 20px;font-size:14px;font-weight:600}"
                + "button:active{background:#1d4ed8}"
                + ".hint{margin-top:14px;font-size:11px;color:#64748b}"
                + "</style></head><body><div class='card'>"
                + "<h2>Tidak dapat terhubung ke NetGuard Monitor</h2>"
                + "<p>Alamat IP laptop mungkin berubah (DHCP). Pastikan laptop dan HP berada di Wi-Fi yang sama, lalu pindai ulang jaringan untuk menemukan server.</p>"
                + "<button onclick=\"NetGuardAndroid.scanAndConnect()\">Scan Ulang Server Wi-Fi</button>"
                + "<div class='hint'>Atau ketuk ikon &quot;Ganti Server&quot; untuk memasukkan alamat manual.</div>"
                + "</div></body></html>";
        webView.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null);
    }

    // -----------------------------------------------------------------
    // DownloadManager untuk ekspor CSV / backup JSON / laporan
    // -----------------------------------------------------------------
    private class DashboardDownloadListener implements DownloadListener {
        @Override
        public void onDownloadStart(String url, String userAgent,
                                    String contentDisposition, String mimetype,
                                    long contentLength) {
            try {
                String fileName = "netguard-download";
                Matcher m = Pattern.compile("filename\\*?=(?:UTF-8'')?\"?([^\";]+)\"?")
                        .matcher(contentDisposition == null ? "" : contentDisposition);
                if (m.find()) fileName = m.group(1);
                if (TextUtils.isEmpty(fileName) || fileName.contains("/")) {
                    fileName = "netguard-" + System.currentTimeMillis();
                }

                DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
                req.setMimeType(mimetype);
                req.addRequestHeader("User-Agent", userAgent);
                req.setTitle("NetGuard Monitor");
                req.setDescription("Mengunduh " + fileName);
                req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);
                req.setAllowedOverMetered(true);
                req.setAllowedOverRoaming(true);

                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                if (dm != null) {
                    dm.enqueue(req);
                    toast("Unduhan dimulai: " + fileName);
                }
            } catch (Exception e) {
                toast("Unduhan gagal: " + e.getMessage());
            }
        }
    }

    // -----------------------------------------------------------------
    // Antarmuka JavaScript untuk halaman error & tombol Ganti Server
    // -----------------------------------------------------------------
    private class JsBridge {
        @JavascriptInterface
        public void scanAndConnect() {
            runOnUiThread(() -> {
                showSetupPanel(false);
                startLanScan();
            });
        }

        @JavascriptInterface
        public void changeServer() {
            runOnUiThread(() -> showSetupPanel(true));
        }
    }

    // -----------------------------------------------------------------
    // Siklus hidup & tombol kembali
    // -----------------------------------------------------------------
    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (keyCode == KeyEvent.KEYCODE_BACK) {
            if (setupPanel != null && setupPanel.getVisibility() == View.VISIBLE) {
                moveTaskToBack(true);
                return true;
            }
            if (webView != null && webView.canGoBack()) {
                webView.goBack();
                return true;
            }
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
        }
        scanExecutor.shutdownNow();
        super.onDestroy();
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }
}
