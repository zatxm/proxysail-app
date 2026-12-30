package org.proxysail.mobile;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.widget.Toast;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class ProxySailBridge {
    private static final int VPN_PERMISSION = 118, PICK_FILE = 119, SAVE_FILE = 120, PICK_PHOTO = 121;
    private static final int INSTALL_PERMISSION = 122;
    private static volatile CountDownLatch installPermission;
    private static volatile WeakReference<Activity> activity = new WeakReference<>(null);
    private static volatile Context context;
    private static volatile long requested;
    private static long awaitingPermission;
    private static String exportPath;

    public static void attach(Activity host) {
        activity = new WeakReference<>(host);
        context = host.getApplicationContext();
        init(context.getFilesDir().getAbsolutePath());
    }

    private static native void init(String home);
    static native String options(long request);
    static native boolean attached(long request, int fd);
    static native void revoked(long request);
    static native void networkChanged(long request);
    private static native void fileResult(String path);

    public static boolean startRequest(long request) {
        Activity host = activity.get();
        if (host == null || host.isFinishing()) return false;
        requested = request;
        host.runOnUiThread(() -> {
            if (request != requested) return;
            try {
                Intent prepare = VpnService.prepare(host);
                if (prepare == null) {
                    startService(request);
                } else {
                    awaitingPermission = request;
                    host.startActivityForResult(prepare, VPN_PERMISSION);
                }
            } catch (RuntimeException error) {
                attached(request, -1);
            }
        });
        return true;
    }

    public static void activityResult(int code, int result, Intent data) {
        if (code == INSTALL_PERMISSION) {
            CountDownLatch waiting = installPermission;
            if (waiting != null) waiting.countDown();
            return;
        }
        if (code == PICK_FILE || code == SAVE_FILE || code == PICK_PHOTO) {
            String source = exportPath;
            exportPath = null;
            if (result != Activity.RESULT_OK || data == null || data.getData() == null) {
                fileResult("");
            } else {
                Uri uri = data.getData();
                new Thread(() -> transferFile(uri, code == SAVE_FILE ? source : null, code == PICK_PHOTO), "ProxySail file transfer").start();
            }
            return;
        }
        if (code != VPN_PERMISSION) return;
        long request = awaitingPermission;
        awaitingPermission = 0;
        if (request == 0 || request != requested) return;
        if (result == Activity.RESULT_OK) startService(request);
        else attached(request, -1);
    }

    private static void startService(long request) {
        Intent intent = new Intent(context, ProxySailVpnService.class).putExtra("request", request);
        try {
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent);
            else context.startService(intent);
        } catch (RuntimeException error) {
            attached(request, -1);
        }
    }

    public static boolean stopRequest(long request) {
        if (requested == request) requested = 0;
        ProxySailVpnService.stop(request);
        return true;
    }

    static boolean isRequested(long request) { return requested == request; }

    public static boolean protectSocket(long request, int fd) {
        return ProxySailVpnService.protect(request, fd);
    }

    public static synchronized String secret(String ref, String value) throws Exception {
        String alias = "org.proxysail.mobile.backup";
        android.content.SharedPreferences prefs = context.getSharedPreferences(alias, Context.MODE_PRIVATE);
        if ("".equals(value)) return prefs.edit().remove(ref).commit() ? "" : null;
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        SecretKey key = (SecretKey) store.getKey(alias, null);
        if (key == null) {
            if (value == null || !prefs.getAll().isEmpty()) return null;
            KeyGenerator gen = KeyGenerator.getInstance("AES", "AndroidKeyStore");
            gen.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            key = gen.generateKey();
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] aad = ref.getBytes(StandardCharsets.US_ASCII);
        if (value == null) {
            String sealed = prefs.getString(ref, null);
            if (sealed == null) return null;
            String[] parts = sealed.split(":", 2);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
            cipher.updateAAD(aad);
            return new String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), StandardCharsets.US_ASCII);
        }
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.updateAAD(aad);
        String sealed = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":" +
                Base64.encodeToString(cipher.doFinal(value.getBytes(StandardCharsets.US_ASCII)), Base64.NO_WRAP);
        return prefs.edit().putString(ref, sealed).commit() ? "" : null;
    }

    public static boolean chooseFile(String path, boolean photo) {
        Activity host = activity.get();
        if (host == null || host.isFinishing()) return false;
        host.runOnUiThread(() -> {
            exportPath = path;
            if (photo) {
                Intent pick = new Intent(Build.VERSION.SDK_INT >= 33
                        ? android.provider.MediaStore.ACTION_PICK_IMAGES : Intent.ACTION_GET_CONTENT);
                pick.setType("image/*");
                try {
                    host.startActivityForResult(pick, PICK_PHOTO);
                } catch (RuntimeException unavailable) {
                    try {
                        host.startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                                .addCategory(Intent.CATEGORY_OPENABLE).setType("image/*"), PICK_PHOTO);
                    } catch (RuntimeException error) {
                        fileResult("-");
                    }
                }
                return;
            }
            Intent intent = new Intent(path == null ? Intent.ACTION_OPEN_DOCUMENT : Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType(path == null ? "*/*" : "application/octet-stream");
            if (path != null) intent.putExtra(Intent.EXTRA_TITLE, new File(path).getName());
            try {
                host.startActivityForResult(intent, path == null ? PICK_FILE : SAVE_FILE);
            } catch (RuntimeException error) {
                fileResult("-");
            }
        });
        return true;
    }

    private static void transferFile(Uri uri, String export, boolean photo) {
        File imported = null;
        try {
            if (export != null) {
                try (InputStream in = new FileInputStream(export);
                     OutputStream out = context.getContentResolver().openOutputStream(uri, "w")) {
                    transfer(in, out, Long.MAX_VALUE);
                }
                fileResult("");
                return;
            }
            String name = "import";
            try (Cursor cursor = context.getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    String supplied = cursor.getString(0);
                    if (supplied != null) name = new File(supplied).getName();
                }
            }
            if (name.isEmpty() || name.equals(".") || name.equals("..")) name = "import";
            File dir = File.createTempFile("import-", ".dir", context.getCacheDir());
            if (!dir.delete() || !dir.mkdir()) throw new IOException("Cannot create import directory");
            imported = new File(dir, name);
            try (InputStream in = context.getContentResolver().openInputStream(uri);
                 OutputStream out = new FileOutputStream(imported)) {
                transfer(in, out, (photo ? 32L : 512L) << 20);
            }
            fileResult(imported.getAbsolutePath());
        } catch (IOException | RuntimeException error) {
            if (imported != null) {
                imported.delete();
                imported.getParentFile().delete();
            }
            fileResult("-");
        }
    }

    private static void transfer(InputStream in, OutputStream out, long limit) throws IOException {
        if (in == null || out == null) throw new IOException("File is unavailable");
        byte[] buffer = new byte[65536];
        for (int n; (n = in.read(buffer)) != -1; ) {
            limit -= n;
            if (limit < 0) throw new IOException("Import is too large");
            out.write(buffer, 0, n);
        }
    }

    private static boolean allowInstall(Activity host) throws InterruptedException {
        if (Build.VERSION.SDK_INT < 26 || host.getPackageManager().canRequestPackageInstalls()) return true;
        CountDownLatch waiting = new CountDownLatch(1);
        installPermission = waiting;
        try {
            host.runOnUiThread(() -> {
                try {
                    host.startActivityForResult(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:" + host.getPackageName())), INSTALL_PERMISSION);
                } catch (RuntimeException unavailable) {
                    waiting.countDown();
                }
            });
            return waiting.await(5, TimeUnit.MINUTES) && host.getPackageManager().canRequestPackageInstalls();
        } finally {
            installPermission = null;
        }
    }

    // Called on the Go download worker. The private APK is removed when this returns.
    public static synchronized int installUpdate(String path, String version) throws Exception {
        Activity host = activity.get();
        if (host == null || host.isFinishing()) return 0;
        PackageManager pm = host.getPackageManager();
        String name = host.getPackageName();
        PackageInfo current = pm.getPackageInfo(name, PackageManager.GET_SIGNATURES);
        PackageInfo next = pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNATURES);
        if (next == null || !name.equals(next.packageName) || !version.equals(next.versionName)
                || next.versionCode <= current.versionCode || next.signatures == null || next.signatures.length == 0
                || !Arrays.equals(current.signatures, next.signatures)) return 3;
        if (!allowInstall(host)) return 2;

        PackageInstaller installer = pm.getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(name);
        if (Build.VERSION.SDK_INT >= 31) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
        }
        int id = installer.createSession(params);
        try (PackageInstaller.Session session = installer.openSession(id)) {
            long size = new File(path).length();
            try (InputStream in = new FileInputStream(path); OutputStream out = session.openWrite("base.apk", 0, size)) {
                transfer(in, out, size);
                session.fsync(out);
            }
            int flags = Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0;
            PendingIntent callback = PendingIntent.getBroadcast(host, id, new Intent(host, InstallResult.class), flags);
            session.commit(callback.getIntentSender());
            id = -1;
            return 1;
        } finally {
            if (id >= 0) installer.abandonSession(id);
        }
    }

    public static final class InstallResult extends BroadcastReceiver {
        @Override public void onReceive(Context context, Intent intent) {
            int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            if (status == PackageInstaller.STATUS_SUCCESS) return;
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm != null) {
                    try {
                        context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                        return;
                    } catch (RuntimeException unavailable) {
                        int id = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1);
                        if (id >= 0) context.getPackageManager().getPackageInstaller().abandonSession(id);
                    }
                }
            }
            boolean zh = "zh".equals(Locale.getDefault().getLanguage());
            Toast.makeText(context, zh ? "未完成安装，请重新检查更新" : "Installation did not finish. Check for updates again.",
                    Toast.LENGTH_LONG).show();
        }
    }

    public static boolean openURL(String url) {
        Activity host = activity.get();
        Uri uri = Uri.parse(url);
        if (host == null || (!"http".equals(uri.getScheme()) && !"https".equals(uri.getScheme()))) return false;
        host.runOnUiThread(() -> {
            try {
                host.startActivity(new Intent(Intent.ACTION_VIEW, uri));
            } catch (RuntimeException error) {
                android.util.Log.w("ProxySail", "Cannot open a browser", error);
            }
        });
        return true;
    }

    // Back on the home screen keeps the UI and VPN running, like the launcher.
    public static boolean moveToBack() {
        Activity host = activity.get();
        if (host == null || host.isFinishing()) return false;
        host.runOnUiThread(() -> host.moveTaskToBack(true));
        return true;
    }
}
