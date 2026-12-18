# Network Warden

**Know exactly what's wrong with your internet, and whose fault it is.**

Network Warden is a small Windows app that sits in the system tray and checks your connection around the clock: your PC, your Wi-Fi and router, your ISP, the international links, DNS, and the apps you actually use (Discord, WhatsApp, Telegram, Zoom, Steam and more). When something breaks, it tells you in plain language **where** the problem is and keeps the evidence you need to complain to your ISP.

- One `.exe`, no installer, no admin rights, no account, no telemetry. All data stays on your PC.
- About **8 MB of data per hour** on the recommended level (from 1 MB/h on Minimum).
- The dashboard works even while the internet is down.
- Windows 10 22H2 or Windows 11.

> **Beta.** Version 2 is a complete rewrite of NetPulse. Please report problems on the [issues page](https://github.com/luvariox/network-warden/issues).
>
> **[⬇ Download Network Warden 2.0.0 beta 4 (NetworkWarden.exe)](https://github.com/luvariox/network-warden/releases/download/v2.0.0-beta.4/NetworkWarden.exe)** · [release notes and checksum](https://github.com/luvariox/network-warden/releases/tag/v2.0.0-beta.4) · unsigned, see step 2 below

## Getting started

1. Download [`NetworkWarden.exe`](https://github.com/luvariox/network-warden/releases/download/v2.0.0-beta.4/NetworkWarden.exe) (beta 4). Newer versions, when there are any, are on the [releases page](https://github.com/luvariox/network-warden/releases).
2. Run it. The beta isn't code-signed yet, so Windows SmartScreen may warn you: choose **More info → Run anyway**. You can check the file against `SHA256SUMS.txt` in the release.
3. A short setup wizard opens in your browser (about a minute). After that, click the tray icon any time to open the dashboard.

Coming from **NetPulse**? Your settings and history (minute data, events, speed tests) are moved over automatically the first time Network Warden starts. Quit NetPulse first so they don't both run.

Tray colours: **green** all good · **amber** degraded · **red** bad / outage · **grey** starting or paused.

## What it does

| | |
|---|---|
| **Plain-language diagnosis** | "Your ISP has packet loss since 8:40 pm. Router and Wi-Fi are fine." Each server learns its own normal latency per network, so "slow" means slower than usual *for you*. |
| **App checks** | Each app is checked the way it connects: messages, media (photos/videos/voice notes), voice and calls separately. Catches partial problems like "only Discord voice" or "WhatsApp media won't load". Detects deliberate blocking (DNS tampering, connection resets) and checks the app's own status page so you know when it's their outage. |
| **Your country, automatically** | Finds your ISP, its upstream networks and international gateways (in Bangladesh: the IIGs), and in-country servers to check against, and uses your country's terms. |
| **Monitoring levels** | Minimum · Low · **Balanced ★** · High · Hardcore · Custom, like game graphics settings, with the data use shown for each. Auto-boost checks more often for 15 minutes while something is wrong. |
| **Networks kept apart** | Home, office and phone hotspot are told apart by ISP + router, each with its own history, normal values and settings. |
| **History** | Latency bands (SmokePing-style), packet loss, an hour-by-weekday heatmap of when problems happen, and "this week vs last week". |
| **Speed test** | Several providers and in-country servers, in-country vs international, single vs multi-connection, latency under load (bufferbloat grade and RPM), loss under load and stability. Shows the data it will use before starting; optional monthly limit; skips metered connections. |
| **Reports** | Printable report for your ISP with uptime, outages, the evening vs daytime comparison and an A–F grade; pick a date range, a daily time window, problems only, privacy mode. Each problem lists the servers tested (address, protocol and port, loss, reply time vs normal) and the route at that moment. Evidence pack (ZIP) with raw data and traceroutes. CSV/Excel export. Add notes to events ("ISP technician came"). |
| **Alerts** | Windows notifications plus Telegram, Discord, ntfy, email or a webhook, per topic. Alerts during an outage are queued and sent when the internet is back. Quiet hours. Weekly summary. |
| **Route health** | Continuous per-hop tracking and traceroutes captured at the moment a problem starts. |
| **Is it me or the server?** | When a server keeps failing, public test points in your country and abroad (Globalping) check it too: "down for everyone", "fails from your country only" or "works for others". |
| **Your plan vs reality** | Enter what your ISP promises (every field optional). Reports compare it with what was measured, including speed by route: inside your ISP, the local exchange (like BDIX), caches and international. |
| **Wi-Fi analyzer** | Signal and link speed over 24 hours, every nearby network, how crowded each channel is and the quietest channel for your router (needs Windows location access, see below). |
| **Data usage per app** *(needs the helper)* | How much each app downloads and uploads, and where it goes: your ISP and its caches, in-country, international, or your own network. Sorted on your PC; alerts on unusual use. |
| **Blocking** *(needs the helper)* | Block ads, trackers, malware and scam sites for every app on this PC, plus optional adult, gambling and social media lists. See which apps tried, allow a site in one click, pause any time. Turning it off puts your DNS setting back. |
| **Network watch** *(off by default)* | Lists devices on your network (name, maker, online/offline) and tells you when a new one joins. Turn on per network. |
| **Router access** *(optional)* | OpenWrt: device names, Wi-Fi clients, per-device traffic, and per-device DNS lookups from the router's log. TP-Link Omada controllers via the official Open API. Everything else works without router access. |
| **Firewall** | See which apps use the internet and where they connect. With the optional helper: close connections, block or allow apps (for an hour or permanently), get told when a new app goes online, or use strict mode (block everything not on your list). |
| **For tinkerers** | Prometheus `/metrics`, daily CSV files, dashboard password, update check (tells you; installs only when you press **Download and install**, after checking the download against the release checksum, and puts the old version back if the new one doesn't start). |

## Why does it ask for Windows location access?

Windows treats Wi-Fi network names as location data. Without location access Network Warden can't see your Wi-Fi name, signal, band/channel or which access point you're on, so networks get named after the router's hardware ID instead. Everything else works. Network Warden never reads or stores your physical location.

## The helper service

Blocking apps, counting data per app and DNS blocking need administrator rights, but Network Warden itself never runs as administrator. If you use them, it installs a small helper service once (Windows asks you to approve it):

- It lives in `C:\Program Files\Network Warden` and only accepts requests from your Windows account, through a named pipe.
- It does a short, fixed list of things (block or allow a program, close a connection, strict mode, remove its rules, count bytes per program, DNS blocking) and checks every request.
- DNS blocking points Windows at a small DNS server on `127.0.0.1` only while the helper runs; turning it off, stopping or removing the helper puts your previous DNS setting back.
- It only uses Windows Defender Firewall rules in the "Network Warden" group. Every rule is listed in the app, and actions are logged in `C:\Program Files\Network Warden\data\helper.log`.
- Strict mode undoes itself after 60 seconds unless you confirm the internet still works.
- **Uninstall helper** on the Firewall page removes the service and every rule it made, and puts your DNS setting back.

## Privacy

Everything is stored only on your PC (`%LOCALAPPDATA%\NetworkWarden`, or next to the exe in portable mode). To measure your connection, Network Warden talks to public servers (Cloudflare, Google, Team Cymru, RIPEstat, speed test servers and the apps you enable). Each of them sees your public IP address, like any website. The full list is on the **About & privacy** page. The M-Lab speed test is off by default because M-Lab publishes results, including IP addresses, as open data.

**Portable mode:** put an empty file named `portable.txt` next to `NetworkWarden.exe`, and settings and data are kept in that folder.

## Building from source

Requirements: Go 1.27+, Node.js 22+.

```powershell
cd web
npm ci
npm run build
cd ..
go build -trimpath -ldflags "-H windowsgui -s -w" -o NetworkWarden.exe .
```

Tests: `go test ./...` and `npm test` (in `web`). The dashboard is Svelte 5 + TypeScript + uPlot and is embedded in the exe; Node.js is only needed to build it.

## License

MIT. See [LICENSE](LICENSE).
