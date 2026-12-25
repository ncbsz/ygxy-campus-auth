package com.campus.auth;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * 校园网认证 - 安卓管理端 v1.1
 *
 * 全新安装即用：不预填、不显示、不保存任何账号信息与历史记录。
 * 通过路由器 HTTP API（/cgi-bin/campus-auth-api）查看状态、一键认证、修改账号密码、
 * 自定义认证门户地址、自定义外网探测间隔（分钟/小时）；启动/刷新时实时查询一次门户状态。
 */
public class MainActivity extends Activity {

    private static final String PREF = "campus_auth";
    private static final String KEY_SERVER = "server";
    private static final String DEF_SERVER = "http://192.168.2.1/cgi-bin/campus-auth-api";
    private static final String AES_KEY = "5a3b9f207411a8ed";
    private static final String PREFIX_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private final ExecutorService pool = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private SharedPreferences sp;
    private TextView tvStatus, tvMsg;
    private EditText etPortal, etUser, etPass, etMin, etMax;
    private Spinner spUnitMin, spUnitMax;
    private boolean busy = false;
    private boolean refreshing = false;
    private boolean initialLiveDone = false;

    private final Runnable autoRefresh = new Runnable() {
        @Override public void run() {
            refreshStatus(!initialLiveDone);
            initialLiveDone = true;
            ui.postDelayed(this, 10000);
        }
    };

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        sp = getSharedPreferences(PREF, MODE_PRIVATE);
        setContentView(buildUi());
        ui.post(autoRefresh);
    }

    @Override protected void onDestroy() {
        super.onDestroy();
        ui.removeCallbacks(autoRefresh);
        pool.shutdownNow();
    }

    // ---------------- UI ----------------

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private String server() {
        return sp.getString(KEY_SERVER, DEF_SERVER);
    }

    private String appVersion() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "1.1";
        }
    }

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(16), dp(16), dp(24));

        TextView title = new TextView(this);
        title.setText("校园网认证");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setOnLongClickListener(v -> { showServerDialog(); return true; });
        root.addView(title);

        TextView ver = new TextView(this);
        ver.setText("版本 v" + appVersion());
        ver.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        ver.setTextColor(Color.parseColor("#888888"));
        ver.setPadding(0, dp(2), 0, 0);
        root.addView(ver);

        tvStatus = new TextView(this);
        tvStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tvStatus.setLineSpacing(dp(2), 1f);
        tvStatus.setPadding(0, dp(8), 0, dp(8));
        tvStatus.setText("正在读取状态…");
        root.addView(tvStatus);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        btnRow.addView(makeButton("立即检查", v -> callApi("check", "立即检查")));
        btnRow.addView(makeButton("强制登录", v -> callApi("login", "强制登录")));
        btnRow.addView(makeButton("注销下线", v -> confirmLogoff()));
        btnRow.addView(makeButton("重启服务", v -> callApi("restart", "重启服务")));
        root.addView(btnRow);

        LinearLayout refreshRow = new LinearLayout(this);
        refreshRow.setOrientation(LinearLayout.HORIZONTAL);
        refreshRow.addView(makeButton("刷新状态", v -> refreshStatus(true)));
        refreshRow.addView(makeButton("运行自检", v -> runSelfTest()));
        root.addView(refreshRow);

        tvMsg = new TextView(this);
        tvMsg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvMsg.setTextColor(Color.parseColor("#555555"));
        tvMsg.setPadding(0, dp(6), 0, dp(6));
        root.addView(tvMsg);

        root.addView(sectionTitle("账号设置"));
        etPortal = makeEdit("认证门户地址（如 http://10.0.0.1，留空不改）", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        root.addView(etPortal);
        etUser = makeEdit("账号", InputType.TYPE_CLASS_TEXT);
        root.addView(etUser);
        etPass = makeEdit("密码（留空表示不修改）", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        root.addView(etPass);

        LinearLayout accRow = new LinearLayout(this);
        accRow.setOrientation(LinearLayout.HORIZONTAL);
        accRow.addView(makeButton("保存并登录", v -> saveAccount(true)));
        accRow.addView(makeButton("仅保存", v -> saveAccount(false)));
        root.addView(accRow);

        root.addView(sectionTitle("外网探测间隔"));
        LinearLayout intRow = new LinearLayout(this);
        intRow.setOrientation(LinearLayout.HORIZONTAL);
        intRow.setGravity(Gravity.CENTER_VERTICAL);

        etMin = new EditText(this);
        etMin.setInputType(InputType.TYPE_CLASS_NUMBER);
        etMin.setHint("最小");
        etMin.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        etMin.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        intRow.addView(etMin);

        spUnitMin = makeSpinner();
        intRow.addView(spUnitMin);

        TextView tilde = new TextView(this);
        tilde.setText("  ~  ");
        tilde.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        intRow.addView(tilde);

        etMax = new EditText(this);
        etMax.setInputType(InputType.TYPE_CLASS_NUMBER);
        etMax.setHint("最大");
        etMax.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        etMax.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        intRow.addView(etMax);

        spUnitMax = makeSpinner();
        intRow.addView(spUnitMax);
        root.addView(intRow);

        root.addView(makeButton("保存间隔", v -> saveInterval()));

        TextView hint = new TextView(this);
        hint.setText("认证门户填校园网认证页面所在的网关地址（如 http://10.0.0.1，留空表示不修改）。账号/密码留空表示不修改密码。门户 IP 变化时，只改 TTL 排除里的门户 IP 与 UA3F「门户直连」那一条规则的 IP（未装 UA3F 则只改 TTL 那条）。探测间隔在最小~最大之间随机取值，只探测外网普通流量、不触碰门户；外网不通时才查门户并登录。范围 10 秒 ~ 7 天。长按标题可修改路由器 API 地址。");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hint.setTextColor(Color.parseColor("#777777"));
        hint.setPadding(0, dp(4), 0, dp(8));
        root.addView(hint);

        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        return sv;
    }

    private TextView sectionTitle(String t) {
        TextView v = new TextView(this);
        v.setText(t);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setPadding(0, dp(16), 0, dp(4));
        return v;
    }

    private Button makeButton(String text, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(2), dp(4), dp(2), dp(4));
        b.setLayoutParams(lp);
        b.setOnClickListener(l);
        return b;
    }

    private EditText makeEdit(String hint, int inputType) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(inputType);
        e.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        return e;
    }

    private Spinner makeSpinner() {
        Spinner s = new Spinner(this);
        ArrayAdapter<String> ad = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, new String[]{"分钟", "小时"});
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        s.setAdapter(ad);
        return s;
    }

    // ---------------- 网络 ----------------

    private String httpGet(String urlStr) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        conn.setConnectTimeout(6000);
        conn.setReadTimeout(25000);
        conn.setRequestMethod("GET");
        conn.setUseCaches(false);
        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            return sb.toString();
        } finally {
            conn.disconnect();
        }
    }

    private void callApi(String action, String label) {
        if (busy) return;
        busy = true;
        tvMsg.setText("执行中：" + label + " …");
        pool.execute(() -> {
            try {
                String resp = httpGet(server() + "?action=" + action);
                String msg = new JSONObject(resp).optString("msg", "完成");
                ui.post(() -> {
                    tvMsg.setText("[" + label + "] " + msg);
                    busy = false;
                    refreshStatus();
                });
            } catch (Exception e) {
                ui.post(() -> { tvMsg.setText("[" + label + "] 失败：" + e.getMessage()); busy = false; });
            }
        });
    }

    private void runSelfTest() {
        if (busy) return;
        busy = true;
        tvMsg.setText("正在运行自检（会查询门户/外网，约几秒）…");
        pool.execute(() -> {
            try {
                final String out = httpGet(server() + "?action=selftest").trim();
                ui.post(() -> {
                    busy = false;
                    tvMsg.setText("自检完成");
                    new AlertDialog.Builder(MainActivity.this)
                        .setTitle("自检结果")
                        .setMessage(out.isEmpty() ? "（无输出）" : out)
                        .setPositiveButton("关闭", null)
                        .show();
                });
            } catch (Exception e) {
                ui.post(() -> { tvMsg.setText("自检失败：" + e.getMessage()); busy = false; });
            }
        });
    }

    private void confirmLogoff() {
        new AlertDialog.Builder(this)
            .setTitle("注销下线")
            .setMessage("注销后外网会断开，守护进程会在下个探测周期自动重新认证。确定继续？")
            .setPositiveButton("确定", (d, w) -> callApi("logoff", "注销下线"))
            .setNegativeButton("取消", null)
            .show();
    }

    private void refreshStatus() {
        refreshStatus(false);
    }

    private void refreshStatus(boolean live) {
        if (refreshing) return;
        refreshing = true;
        final boolean useLive = live;
        if (useLive) {
            ui.post(() -> tvMsg.setText("正在实时查询门户状态…"));
        }
        pool.execute(() -> {
            try {
                JSONObject j = new JSONObject(httpGet(server() + "?action=" + (useLive ? "status_live" : "status")));
                final String text = formatStatus(j);
                ui.post(() -> {
                    tvStatus.setText(text);
                    refreshing = false;
                    if (useLive) tvMsg.setText("状态已刷新（已实时查询门户）");
                });
            } catch (Exception e) {
                ui.post(() -> {
                    tvStatus.setText("无法连接路由器 API\n" + server() + "\n" + e.getMessage());
                    refreshing = false;
                });
            }
        });
    }

    private String formatStatus(JSONObject j) {
        int state = j.optInt("state", -1);
        String st;
        switch (state) {
            case 0: st = "已认证"; break;
            case 1: st = "未认证"; break;
            case 2: st = "门户不可达"; break;
            default: st = "尚未检查";
        }
        int daemon = j.optInt("daemon", 0);
        String text = "认证状态：" + st + "\n"
            + "当前 IP：" + j.optString("ip", "-") + "\n"
            + "探测间隔：" + fmtInterval(j.optInt("interval_min", 0)) + " ~ " + fmtInterval(j.optInt("interval_max", 0)) + "（随机）\n"
            + "守护进程：" + (daemon == 1 ? "运行中" : "未运行");
        if (j.optInt("stale", 0) == 1)
            text += "\n（状态缓存可能已过期，点「刷新状态」实时查询）";
        String alert = j.optString("alert", "");
        if (!alert.isEmpty())
            text += "\n告警：" + alert;
        return text;
    }

    private String fmtInterval(int sec) {
        if (sec <= 0) return "-";
        if (sec % 3600 == 0) return (sec / 3600) + " 小时";
        if (sec % 60 == 0) return (sec / 60) + " 分钟";
        return sec + " 秒";
    }

    // ---------------- 操作 ----------------

    private void saveAccount(boolean thenLogin) {
        if (busy) return;
        final String user = etUser.getText().toString().trim();
        final String pw = etPass.getText().toString();
        String portalRaw = etPortal.getText().toString().trim();
        if (!portalRaw.isEmpty()) {
            if (!portalRaw.matches("^https?://.*")) portalRaw = "http://" + portalRaw;
            portalRaw = portalRaw.replaceAll("/+$", "");
            if (!portalRaw.matches("^https?://[0-9A-Za-z._-]+(:\\d+)?(/[0-9A-Za-z._/-]*)?$")) {
                tvMsg.setText("认证门户地址格式不正确（示例 http://10.0.0.1）");
                return;
            }
        }
        final String portal = portalRaw;
        if (user.isEmpty()) { tvMsg.setText("请输入账号"); return; }
        if (!pw.isEmpty() && pw.length() >= 24) { tvMsg.setText("密码长度需小于 24 位"); return; }
        busy = true;
        tvMsg.setText("正在保存配置…");
        pool.execute(() -> {
            try {
                StringBuilder q = new StringBuilder("action=setconfig&user=" + URLEncoder.encode(user, "UTF-8"));
                if (!portal.isEmpty()) {
                    q.append("&portal=").append(URLEncoder.encode(portal, "UTF-8"));
                }
                if (!pw.isEmpty()) {
                    String ciphers = genCiphers(pw);
                    q.append("&ciphers=").append(URLEncoder.encode(ciphers, "UTF-8"));
                }
                String resp = httpGet(server() + "?" + q);
                JSONObject j = new JSONObject(resp);
                if (!j.optBoolean("ok", false)) {
                    final String m = j.optString("msg", "保存失败");
                    ui.post(() -> { tvMsg.setText("保存失败：" + m); busy = false; });
                    return;
                }
                String finalMsg = "配置已保存";
                if (thenLogin) {
                    String lr = httpGet(server() + "?action=login");
                    String lm = new JSONObject(lr).optString("msg", "");
                    finalMsg += "；登录：" + lm;
                }
                final String fm = finalMsg;
                ui.post(() -> {
                    tvMsg.setText(fm);
                    etPass.setText("");
                    busy = false;
                    refreshStatus();
                });
            } catch (Exception e) {
                ui.post(() -> { tvMsg.setText("保存失败：" + e.getMessage()); busy = false; });
            }
        });
    }

    private void saveInterval() {
        if (busy) return;
        String smin = etMin.getText().toString().trim();
        String smax = etMax.getText().toString().trim();
        if (smin.isEmpty() || smax.isEmpty()) { tvMsg.setText("请填写探测间隔"); return; }
        long vmin, vmax;
        try {
            vmin = Long.parseLong(smin) * (spUnitMin.getSelectedItemPosition() == 1 ? 3600L : 60L);
            vmax = Long.parseLong(smax) * (spUnitMax.getSelectedItemPosition() == 1 ? 3600L : 60L);
        } catch (NumberFormatException e) {
            tvMsg.setText("间隔格式不正确");
            return;
        }
        if (vmin < 10) { tvMsg.setText("最小间隔不能小于 10 秒"); return; }
        if (vmax > 7L * 86400) { tvMsg.setText("最大间隔不能超过 7 天"); return; }
        if (vmin > vmax) { tvMsg.setText("最小间隔不能大于最大间隔"); return; }
        busy = true;
        tvMsg.setText("正在保存间隔…");
        final long fmin = vmin, fmax = vmax;
        pool.execute(() -> {
            try {
                String resp = httpGet(server() + "?action=setconfig&interval_min=" + fmin + "&interval_max=" + fmax);
                JSONObject j = new JSONObject(resp);
                final String m = j.optString("msg", "完成");
                ui.post(() -> { tvMsg.setText("保存间隔：" + m); busy = false; refreshStatus(); });
            } catch (Exception e) {
                ui.post(() -> { tvMsg.setText("保存失败：" + e.getMessage()); busy = false; });
            }
        });
    }

    private void showServerDialog() {
        final EditText e = new EditText(this);
        e.setText(server());
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        new AlertDialog.Builder(this)
            .setTitle("路由器 API 地址")
            .setView(e)
            .setPositiveButton("保存", (d, w) -> {
                String v = e.getText().toString().trim();
                if (!v.isEmpty()) {
                    sp.edit().putString(KEY_SERVER, v).apply();
                    refreshStatus();
                }
            })
            .setNegativeButton("取消", null)
            .show();
    }

    // ---------------- 密码密文（AES-128-ECB, ZeroPadding(4位随机前缀+密码), hex） ----------------

    private static String encryptHex(String plain) throws Exception {
        byte[] data = plain.getBytes(StandardCharsets.UTF_8);
        int pad = (16 - (data.length % 16)) % 16;
        byte[] buf = new byte[data.length + pad];
        System.arraycopy(data, 0, buf, 0, data.length);
        Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"));
        byte[] out = c.doFinal(buf);
        StringBuilder sb = new StringBuilder();
        for (byte b : out) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static String genCiphers(String pw) throws Exception {
        SecureRandom rnd = new SecureRandom();
        StringBuilder all = new StringBuilder();
        for (int i = 0; i < 24; i++) {
            StringBuilder prefix = new StringBuilder();
            for (int j = 0; j < 4; j++) prefix.append(PREFIX_CHARS.charAt(rnd.nextInt(61)));
            if (i > 0) all.append(' ');
            all.append(encryptHex(prefix + pw));
        }
        return all.toString();
    }
}
