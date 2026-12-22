<p align="center">
  <img src="assets/icon.png" width="128" height="128" alt="Tunnelka" />
</p>

<h1 align="center">Tunnelka</h1>

<p align="center">
  A VPN client for VLESS, VMess, Trojan, Shadowsocks, Hysteria2 and TUIC subscriptions.<br />
  Windows and Android.
</p>

<p align="center">
  <a href="https://imvl1.github.io/Tunnelka_VPN/"><b>Download</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/ImVl1/Tunnelka_VPN/releases/latest">Latest release</a>
  &nbsp;·&nbsp;
  <a href="README.ru.md">Читать на русском</a>
</p>

<p align="center">
  <img src="assets/screenshots/windows-servers.png" width="640" alt="Tunnelka for Windows" />
  &nbsp;
  <img src="assets/screenshots/android-home.png" width="200" alt="Tunnelka for Android" />
</p>

## Features

**Subscriptions.** Paste the link from your provider's bot or dashboard: Marzban, Remnawave, 3x-ui, Hiddify and other panels work out of the box. Tunnelka shows remaining traffic, the expiry date and provider announcements, and refreshes subscriptions automatically once a day after launch. Plain and base64 link lists and sing-box / Xray JSON configs are supported. Individual servers can be added as links. On a phone, subscriptions can be added by scanning a QR code, and shared as a link or QR code.

**Protocols.** VLESS (REALITY, TLS, XTLS Vision, XHTTP, WebSocket, gRPC, HTTPUpgrade), VMess, Trojan, Shadowsocks and Shadowsocks 2022, Hysteria2 with port hopping, TUIC, SOCKS5 and HTTP(S).

**Split tunneling.**
- By app: "everything through the VPN except selected apps" or "only selected apps through the VPN". Each mode keeps its own list.
- By site: "through the VPN" and "direct" lists of domains, IP addresses and subnets.
- Russian sites and IP addresses can be sent direct with a single switch.

**Connection.**
- Automatic selection of the lowest-latency server — per subscription, plus "Auto+" across all subscriptions. Switching between servers without dropping the connection.
- The arrow next to a server opens its address list with per-address latency. Tunnelka discovers a server's other addresses automatically when the provider exposes them; you can also pin a specific IP or add one manually.
- While the VPN is on, Tunnelka keeps checking the connection. If a server goes down, it switches to a similar working one: same connection type first, then same country (the order is configurable). On Android this works even when the app is closed.
- "Whitelist internet" disables the Russian-site direct rule when using a Russian server. Other routing rules still apply.
- Windows supports TUN with routing rules and a system proxy for programs that use it. Optional fallback can switch TUN to the proxy when connectivity fails. The home screen shows the active mode.
- Android supports a system VPN with per-app rules, a Quick Settings tile, Pause and Disconnect buttons in the notification, and Always-on VPN. The VPN keeps running after the app is swiped away from recents.

**Security.**
- The Windows kill switch requests a default outbound block. Firewall exceptions still apply. The app checks current profiles separately from your preference and warns when coverage is incomplete or unverified. The VPN can stay connected if activation fails. A saved block can persist after disconnect until you reconnect or choose Unblock. On Android, use the system Always-on VPN and Block connections without VPN settings.
- DNS follows the routing policy. Excluded traffic, Russian domains (when direct routing is enabled), and lookups needed to reach VPN servers can use direct DNS. Turning IPv6 off rejects IPv6 traffic handled by the core. Programs that ignore the system proxy can use their own network and DNS settings.
- The internal proxy for Windows TUN and Android uses a random loopback port and credentials. Windows system proxy mode, including fallback, uses loopback without a password for compatibility. Other local programs can use it. Port 0 selects a random port. You can also set a fixed port.
- Android sharing is opt-in and uses a separate proxy without a password. Enable the hotspot or USB tethering first. Share only on trusted networks. The listener uses the approved local IPv4 addresses and rejects non-private sources. When a local network change is detected or the app process restarts, toggle sharing off and on to approve the current networks again.

**Convenience.** Tray icon, start with Windows and connect on launch (both off by default), and a log viewer. On Android, the VPN can be shared with devices connected to the phone's hotspot or USB tethering (they set the phone as a proxy in their Wi-Fi settings; the same site rules apply).

## System requirements

- Windows 10 or 11, 64-bit. TUN mode requires administrator rights.
- Android 7.0 or newer on an arm64 processor (almost every modern phone).

## How it works

The interface and logic are written in Rust with [Tauri](https://tauri.app) and shared between both platforms. Connections are handled by [sing-box](https://github.com/SagerNet/sing-box); servers that sing-box doesn't support (XHTTP, VLESS Encryption) are run through [Xray-core](https://github.com/XTLS/Xray-core) automatically. On Android the tunnel is created by the system VpnService together with [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel).

## License

Tunnelka is released under the MIT license. The bundled cores keep their own licenses: sing-box — GPL-3.0, Xray-core — MPL-2.0, hev-socks5-tunnel — MIT. The Inter font is licensed under the SIL Open Font License 1.1.
