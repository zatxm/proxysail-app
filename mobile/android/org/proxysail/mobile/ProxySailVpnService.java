package org.proxysail.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.IOException;
import org.json.JSONObject;
import org.json.JSONException;
import android.content.pm.PackageManager;
import android.net.IpPrefix;
import java.util.HashMap;
import java.util.Map;

public final class ProxySailVpnService extends VpnService {
    private static volatile ProxySailVpnService active;
    private volatile long request;
    private ConnectivityManager.NetworkCallback networkCallback;
    private static final String CHANNEL = "proxysail-vpn";
    private static final int NOTIFICATION = 19;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        long id = intent == null ? 0 : intent.getLongExtra("request", 0);
        if (id == 0 || !ProxySailBridge.isRequested(id)) {
            if (request == 0) stopSelf(startId);
            return START_NOT_STICKY;
        }
        stopWatchingNetwork();
        if (request != 0 && request != id) ProxySailBridge.revoked(request);
        request = id;
        active = this;
        try {
            startForeground(NOTIFICATION, notification());
            String raw = ProxySailBridge.options(id);
            if (raw == null) throw new IllegalStateException("VPN request expired");
            JSONObject opts = new JSONObject(raw);
            Builder builder = new Builder().setSession("ProxySail").setMtu(opts.optInt("mtu", 1500))
                    .addAddress("172.29.45.1", 30).addAddress("fdfe:29:45::1", 126)
                    .addRoute("0.0.0.0", 0).addRoute("::", 0);
            if (!opts.optBoolean("systemDNS")) builder.addDnsServer("172.29.45.2").addDnsServer("fdfe:29:45::2");
            for (String subnet : opts.optString("exclude").trim().split("\\s+")) {
                if (subnet.isEmpty()) continue;
                if (Build.VERSION.SDK_INT < 33) throw new IllegalArgumentException("Excluded routes require Android 13");
                String[] parts = subnet.split("/");
                builder.excludeRoute(new IpPrefix(java.net.InetAddress.getByName(parts[0]), Integer.parseInt(parts[1])));
            }
            for (String name : opts.optString("apps").trim().split("\\s+")) {
                if (name.isEmpty()) continue;
                if (opts.optBoolean("allowOnly")) builder.addAllowedApplication(name);
                else builder.addDisallowedApplication(name);
            }
            ParcelFileDescriptor tunnel = builder.setBlocking(false).establish();
            if (tunnel == null) throw new IllegalStateException("VPN permission revoked");
            int fd = tunnel.detachFd();
            if (!ProxySailBridge.attached(id, fd)) {
                ParcelFileDescriptor.adoptFd(fd).close();
                stopSelf();
            } else {
                watchNetwork(id);
            }
        } catch (RuntimeException | IOException | JSONException | PackageManager.NameNotFoundException error) {
            ProxySailBridge.attached(id, -1);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void watchNetwork(long id) {
        ConnectivityManager networks = getSystemService(ConnectivityManager.class);
        NetworkRequest physical = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            private final Map<Network, LinkProperties> links = new HashMap<>();

            @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
                if (!properties.equals(links.put(network, properties))) {
                    ProxySailBridge.networkChanged(id);
                }
            }

            @Override public void onLost(Network network) {
                if (links.remove(network) != null) ProxySailBridge.networkChanged(id);
            }
        };
        try {
            networks.registerNetworkCallback(physical, callback);
            networkCallback = callback;
        } catch (RuntimeException error) {
            Log.w("ProxySailVpn", "Cannot watch physical network changes", error);
        }
    }

    private void stopWatchingNetwork() {
        if (networkCallback != null) {
            getSystemService(ConnectivityManager.class).unregisterNetworkCallback(networkCallback);
            networkCallback = null;
        }
    }

    private Notification notification() {
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        PendingIntent target = PendingIntent.getActivity(this, 0, launch, PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager.class).createNotificationChannel(
                    new NotificationChannel(CHANNEL, "ProxySail VPN", NotificationManager.IMPORTANCE_LOW));
            builder = new Notification.Builder(this, CHANNEL);
        } else {
            builder = new Notification.Builder(this);
        }
        return builder.setContentTitle("ProxySail VPN").setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(target).setOngoing(true).build();
    }

    static boolean protect(long id, int fd) {
        ProxySailVpnService service = active;
        return service != null && service.request == id && service.protect(fd);
    }

    static void stop(long id) {
        new Handler(Looper.getMainLooper()).post(() -> {
            ProxySailVpnService service = active;
            if (service != null && service.request == id) service.stopSelf();
        });
    }

    @Override public void onRevoke() { stopSelf(); }

    @Override public void onDestroy() {
        stopWatchingNetwork();
        if (active == this) active = null;
        long id = request;
        request = 0;
        if (id != 0) ProxySailBridge.revoked(id);
        stopForeground(true);
        super.onDestroy();
    }
}
