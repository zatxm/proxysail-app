# ProxySail

**English** · [简体中文](README.md)

ProxySail is a lightweight proxy client for Linux, Windows, macOS, Android, and iOS, designed to keep CPU and memory use low. Import proxy nodes or subscriptions, route traffic using rules or through the selected node, and manage DNS and connection logs in the app.

## Install

Download the installer for your operating system and processor from [GitHub Releases](https://github.com/zatxm/proxysail-app/releases). Choose `amd64` or `x86_64` for Intel and AMD PCs, and `arm64` or `aarch64` for 64-bit ARM. On macOS, choose `arm64` for Apple silicon or `amd64` for Intel.

| System | Package | Install |
| --- | --- | --- |
| Ubuntu, Debian, Linux Mint | `.deb` | `sudo apt install ./filename.deb` |
| Fedora | `.rpm` | `sudo dnf install ./filename.rpm` |
| openSUSE | `.rpm` | `sudo zypper install ./filename.rpm` |
| Arch Linux, Manjaro, EndeavourOS, Arch Linux ARM | `.pkg.tar.zst` | `sudo pacman -U ./filename.pkg.tar.zst` |
| Other glibc-based Linux distributions | `-linux-*.tar.gz` | Extract the archive and run `./install.sh` as your desktop user |
| Windows | `-setup.exe` | Run the installer and choose where to keep the app and your data |
| macOS | `.pkg` | Open the installer, then launch ProxySail from Applications |

On Linux, open ProxySail from your application menu as your desktop user. ProxySail needs an X11 or XWayland session and the X11 client library (`libX11.so.6`). File dialogs use Zenity. The archive installer expects you to install these dependencies with your distribution's package manager. Run `./uninstall.sh` from the extracted archive to remove that installation.

While ProxySail is running, use its tray icon to show the main window or quit. The icon appears in the Linux desktop panel, Windows notification area, or macOS menu bar. On GNOME, enable the AppIndicator extension if the panel does not show tray icons.

### Mobile

On Android 6 or later, download `-Android-arm64.apk` for most phones or `-Android-x86_64.apk` for Intel or AMD devices and x86-64 emulators. Import and select a node, choose **Rules** or **Global**, and approve the VPN prompt the first time you connect.

On iOS 15 or later, import and select a WireGuard node, connect in **Global** mode, and approve the VPN prompt. Install a signed build provisioned for your device or use TestFlight.

## Connect

1. On **Home**, open **More** at the top right and select **Import** to paste node links or a subscription URL, or to upload a configuration file. Use **Create** to enter a node manually.
2. Select a node and choose a **Proxy** mode. **Rules** uses your routing configuration. **Global** sends traffic through the selected node.
3. Turn on **Connect**. For apps that use a local proxy, use the address and port shown in **Settings → Proxy**.

Use **Latency test** to compare nodes. Choose **Auto select** from a node group’s **More** menu to toggle automatic selection for that group. A lightning icon marks groups with it turned on. The **More** menus of groups and nodes also hold edit, copy, share and delete. When connecting, ProxySail tests the group containing the selected node and uses its fastest available node if auto select is on. Turning it on for the connected group runs a test immediately. On desktop, **Global + TUN** routes system TCP and UDP traffic through ProxySail. Use a platform installer and approve the system prompt when prompted. On Linux, this mode also requires a TUN device, `ip`, and `pkexec`.

## Routing, DNS, and logs

- In **Settings → Proxy**, you can allow LAN devices to connect, require a username and password, or configure an upstream proxy.
- Open **Routing rules** in **Settings** to choose a routing configuration, manage custom rules, and adjust the region or update schedule. Subscription rules apply to the nodes from that subscription.
- Open **DNS settings** to change resolvers, run a query, or open the DNS leak test. Without a DNS core, as on phones, the leak test opens the web check directly.
- In **Data**, turn on proxy or DNS logging and set an automatic cleanup interval. Proxy logs record each connection when it ends, with its destination, matched rule, outbound node, duration, and upload/download traffic; rejected or failed connections are recorded immediately, and plaintext HTTP requests also record the URL and method. HTTPS remains encrypted, so logs show the connection target for encrypted requests. The **App logs** tab shows ProxySail's own events, such as connecting, disconnecting, updates, and errors.

## Back up and find your data

Choose **Back up now** in **Settings → Backups** to save the entire app configuration. ProxySail holds up to three backups. Delete one before creating another. Restoring also brings back the proxy mode, LAN sharing and credentials, upstream proxy, TCP/UDP preferences, speed and latency test settings, and logging preferences. When a rule database is installed, the backup includes it in a compressed archive. Use **Download backup** on a saved backup to move it to another computer. On that computer, choose **Import backup** and confirm to replace the current settings. Log history, caches, and live connections are excluded. Use **Export nodes** in the Home **More** menu to transfer just nodes and subscriptions. Backups may contain proxy credentials. If a node refers to an external certificate by path, copy that file to the corresponding path on the new device.

The data folder defaults to `~/.proxysail` on Linux and macOS. Windows uses the folder chosen during installation, defaulting to `%USERPROFILE%\.proxysail`. Uninstalling the app keeps this folder.

[Third-party notices](THIRD_PARTY.md)
