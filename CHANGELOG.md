# What's new in Network Warden

Newest version first. Each version lists what's **new**, what's **fixed** and what **changed**, in plain words. This file is also shown inside the app (sidebar → What's new) and used for the release notes on GitHub.

## 2.0.0-beta.2 — not released yet

### New
- **Search everything:** press Ctrl+K (or /) anywhere, or use the box on the Settings page. Find any page, setting, server, app or device, even with everyday words like "autostart" or "discord". Choosing a result opens it and highlights it.
- **Send feedback from the app:** report a bug, suggest an idea or share feedback. Network Warden fills in a GitHub issue for you, with optional app information that contains nothing personal.
- **What's new:** this page. After each update, a banner tells you what changed.
- **Your connection in reports:** reports now show your internet provider and network number (AS), public IPv4 and IPv6 addresses, the ISP's first router, connection type, router, DNS servers, whether your address is shared with other customers (CGNAT), and every address change during the report period, so your ISP can find your line. Privacy mode leaves the addresses out.

### Fixed
- Discord and webhook alerts couldn't be saved: the address was asked for again even though the test message worked.

## 2.0.0-beta.1 — December 17, 2026

### New
- First beta of Network Warden 2, a complete rewrite of NetPulse.
- Plain-language diagnosis of where a problem is: this PC, Wi-Fi/router, ISP, international links, DNS or one app.
- App checks for Discord (including voice), WhatsApp and Telegram (including media), Zoom, Teams, Steam and more, with blocking detection and status pages.
- Country-aware monitoring: finds your ISP's upstreams, international gateways and in-country servers.
- Monitoring levels (Minimum to Hardcore, Balanced recommended) with data-use estimates and auto-boost.
- New dashboard with setup wizard, history charts and heatmap, timeline with notes, ISP reports and evidence packs.
- Speed test v2: several servers, in-country vs international, latency under load, stability.
- Phone alerts (Telegram, Discord, ntfy, email, webhook), queued while the internet is down.
- Network watch (off by default), OpenWrt and Omada router access, and PC firewall controls with an optional helper service.
- One SQLite data file, no data lost on quit or Windows shutdown, CSV export.
