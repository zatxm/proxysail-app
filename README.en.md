# ProxySail

**English** · [简体中文](README.md)

ProxySail is a lightweight proxy client for Linux, Windows, macOS, Android, and iOS, designed to keep CPU and memory use low. Import proxy nodes or subscriptions, route traffic using rules or through the selected node, and manage DNS and connection logs in the app.

![ProxySail desktop home screen connected to Tokyo, showing node protocols and latency](docs/screenshots/desktop-en.png)

*Screenshots use the Classic White theme and sample data for nodes, latency, and traffic.*

## Install

Download the installer for your operating system and processor from [GitHub Releases](https://github.com/zatxm/proxysail-app/releases). Choose `amd64` or `x86_64` for Intel and AMD PCs, and `arm64` or `aarch64` for 64-bit ARM. On macOS, choose `arm64` for Apple silicon or `amd64` for Intel.

| System | Package | Install |
| --- | --- | --- |
| Ubuntu, Debian, Linux Mint | `.deb` | `sudo apt install ./filename.deb` |
| Fedora | `.rpm` | `sudo dnf install ./filename.rpm` |
| openSUSE | `.rpm` | `sudo zypper install ./filename.rpm` |
| Arch Linux, Manjaro, EndeavourOS, Arch Linux ARM | `.pkg.tar.zst` | `sudo pacman -U ./filename.pkg.tar.zst` |
| Other glibc-based Linux distributions | `-linux-*.tar.gz` | Extract the archive and run `./install.sh` as your desktop user |
| Windows installer | `-setup.exe` | Choose the app and data folders and optionally create a desktop shortcut |
| Windows portable | `-portable.zip` | Extract all files to a writable folder and run `ProxySail.exe`. Move the entire folder to relocate the app |
| macOS | `.pkg` | Open the installer, then launch ProxySail from Applications |

On Linux, open ProxySail from your application menu as your desktop user. ProxySail supports Wayland and X11. X11 and XWayland need the X11 client library (`libX11.so.6`). File dialogs use Zenity. For the archive installer, install these dependencies with your distribution's package manager. Run `./uninstall.sh` from the extracted archive to remove that installation.

While ProxySail is running, use its tray icon to show the main window or quit. The icon appears in the Linux desktop panel, Windows notification area, or macOS menu bar. On GNOME, enable the AppIndicator extension if the panel does not show tray icons.

### Mobile

On Android 6 or later, download `-Android-arm64.apk` for most phones or `-Android-x86_64.apk` for Intel or AMD devices and x86-64 emulators. Import and select a node, choose **Rules** or **Global**, and approve the VPN prompt the first time you connect.

On iOS 15 or later, install a signed build provisioned for your device or use TestFlight. Import and select a node, choose **Rules** or **Global**, and approve the VPN prompt the first time you connect.

<p align="center">
  <a href="docs/screenshots/mobile-home-en.png"><img src="docs/screenshots/mobile-home-en.png" width="32%" alt="Mobile Home screen for selecting a node and connecting"></a>
  <a href="docs/screenshots/mobile-data-en.png"><img src="docs/screenshots/mobile-data-en.png" width="32%" alt="Mobile Data screen showing connection time, traffic, and current speeds"></a>
  <a href="docs/screenshots/mobile-settings-en.png"><img src="docs/screenshots/mobile-settings-en.png" width="32%" alt="Mobile Settings screen with app and connection options"></a>
</p>

## Connect

1. On **Home**, open **More → Import** to paste a link, enter a subscription URL, or import a file. Use the scan icon next to **Method** to scan a QR code with your camera or choose a picture from your phone or computer. On desktop, you can also choose **Scan screen**. Review the node or subscription before selecting **Save**. Use **Create** to configure a node manually.
2. Select a node and choose a **Proxy** mode. **Rules** uses your routing configuration. **Global** sends traffic through the selected node.
3. Turn on **Connect**. For apps that use a local proxy, use the address and port shown in **Settings → Proxy**.

Use the lightning bolt beside **Local nodes** or a subscription name to toggle **Auto select** for that group. When the bolt is highlighted, ProxySail connects to the available node with the lowest latency in the group. Turning it on for the connected group runs a test immediately.

Choose **Latency test** from the list’s **More** menu to compare nodes, or from a single node’s menu to test just that node. The **More** menus also offer actions such as editing, copying, sharing, and deleting.

**More → Export nodes** saves your local nodes and subscription URLs. Importing the file fetches each subscription again and updates matching URLs in place. Keep the file private because it can contain node passwords and subscription tokens.

On desktop, choose how apps connect to ProxySail on **Home**. Both **Rules** and **Global** work with either option.

- **System proxy** configures apps that follow system settings on Windows, macOS, and Linux with GNOME. Disconnecting restores your previous settings.
- **TUN** handles TCP and UDP traffic, including traffic from apps that ignore system proxy settings. Approve the system prompt. On Linux, TUN requires a TUN device, `ip`, and `pkexec`. Phones use the system VPN. On Android, use **Network and TUN** to include or exclude apps by package name.
- With both switches off, desktop apps can still connect through the local proxy port.

### Protocol options

In **Settings → Connect → TLS settings**, you can enable fragmentation, mixed-case SNI and padding independently. All three are off by default. When editing a node, go to **TLS settings → Fragmentation**. Choose **Follow system** to inherit the app settings, **Custom** to configure that node or **Off** to disable all three options for the node. TLS encryption and certificate verification keep their existing settings.

Enter a single value or a range for fragment size and delay, such as `10-30` bytes and `2-8` ms. Mixed-case SNI changes the capitalization of the hostname sent during the handshake. With padding enabled, enter a byte count or range, or leave it blank to pick a random size from 1 to 1500 bytes per handshake. TCP uses the TLS padding extension. Hysteria2 and TUIC use a QUIC transport parameter for padding and fragment only the ClientHello. Padding changes the handshake fingerprint.

- VLESS accepts encryption settings supplied by your provider. For XDRIVE, select the storage service and enter its location and credentials.
- If your server supports stream PacketAddr, choose `stream` under **UDP encapsulation**.
- TrustTunnel accepts your provider's TLS handshake authentication key. AnyTLS lets you disable session reuse per node.

## Routing, DNS, and logs

- In **Settings → Proxy**, you can allow LAN devices to connect, require a username and password, or configure an upstream proxy. On phones, enable the local listener only if other apps need an HTTP or SOCKS5 port. It is off by default.
- Open **Routing rules** in **Settings** to choose a routing configuration, manage custom rules, and adjust the region or update schedule. Subscription rules apply to the nodes from that subscription.
- Open **DNS settings** to set direct and proxied resolvers, add backup servers, choose sequential fallback or parallel queries, run a query, or open the DNS leak test. When connected, the report checks bootstrap, direct and proxied DNS. On phones, it also checks whether the VPN handles DNS requests. Open the web test from the report for an additional check.
- In **Data**, turn on proxy or DNS logging and set an automatic cleanup interval. Proxy logs record each connection when it ends, with its destination, matched rule, outbound node, duration, and upload/download traffic; rejected or failed connections are recorded immediately, and plaintext HTTP requests also record the URL and method. HTTPS remains encrypted, so logs show the connection target for encrypted requests. The **App logs** tab shows ProxySail's own events, such as connecting, disconnecting, updates, and errors.

Use **Data → Active connections** to search for and close connections. Monthly totals only include retained proxy logs. Redaction applies to new entries. Older entries may still contain browsing details when exported.

## General settings

Open **Settings → General** to change the language and theme. On desktop you can also choose the startup window state and a resolution preset. A preset scales the content inside the window. On Linux, restart ProxySail after changing the window system.

Use **App updates** to see your current version or check for updates. Automatic updates check when enabled, at startup, and every six hours while ProxySail is running. Connect to a node and turn on **Proxy** to check for updates and download installers over your current ProxySail connection. On Android, tap **Update** to download, verify and start installing the update. If prompted, allow ProxySail to install apps, then return and follow the system prompts. On iOS, if a signed IPA is available, use your original installation method to update.

## Backup and sync

Open **Settings → Backup and sync**. Choose **Export encrypted backup** to create a `.psbak` file or **Restore backup** to open one. Enter the password you set when exporting. Existing backup files can also be restored from the `backups` folder in your data directory.

**Nodes and subscriptions** saves local nodes, subscription URLs and your subscription settings. Downloaded nodes, provider rules and usage counters stay on the device. Make sure you can reach your subscriptions when restoring on a new device.

Choose which data to back up or sync. **App settings** includes all General and Connectivity test settings. **Proxy** covers the local listener, network sharing, and upstream proxy. You can select **TCP/UDP/TLS** and **DNS settings** separately. **Data settings** includes the proxy and DNS logging switches and the log retention period. Log history, caches, and live connections stay on the device. Copy any external certificate files referenced by nodes separately.

Add a sync service, then select **Sync now**. Services include WebDAV, S3, GitHub Gist, Gitee, Gitea, GitLab, Google Drive, OneDrive, Baidu Netdisk, SSH, SFTP, and FTP. File-server paths are relative to the login directory. SSH and SFTP support passwords and private keys. Select **Test connection** before connecting for the first time. If the server is unknown, verify its key, select **Trust and connect**, then save. If the key changes, verify it in the server console before selecting **Verified, trust new key**. SSH and SFTP share trusted keys for the same host and port. ProxySail saves approved server keys in `known_hosts` in its own data directory. It does not read or modify `~/.ssh/known_hosts`. FTP sends login credentials in plaintext. Backup files are encrypted locally. Use the same remote file and backup password on both devices. If both devices change the same category, ProxySail reports a conflict. Review the changes, then choose **Restore from cloud** or **Overwrite cloud backup**. You can save credentials in secure device storage and sync automatically while the app is running. The service's **Proxy** switch uses your active ProxySail connection. Local backups include the downloaded rule database.

The data folder defaults to `~/.proxysail` on Linux and macOS. The Windows installer uses the folder you choose, defaulting to `%USERPROFILE%\.proxysail`. Uninstalling the app keeps this folder. The portable edition keeps its own settings and logs in `user-data` beside the executable. On another computer, re-enter any sync passwords saved in Windows Credential Manager.
