# NetPulse v2 plan (draft, for discussion; nothing built yet)

Status: proposal, 2026-12-15. Answers to the open questions (bottom of this file and in chat) decide the final shape.

## Decisions so far (2026-12-17)
- **Name**: Network Warden (repo `luvariox/network-warden`, renamed 2026-12-17).
- **Platform**: Windows app only (no Linux/Pi for now).
- **Firewall**: PC-level only for now (Windows Defender Firewall, NetPulse rule group). Both modes: *see & control* and *strict (default-deny)* with learning period, essentials allow-list, "keep changes?" auto-revert and one-click restore.
- **Admin**: small elevated helper service, installed only when firewall features are switched on; named-pipe IPC restricted to the installing user; fixed command list; every action logged; uninstall button. Helper must live in an admin-protected folder (Program Files).
- **Routers**: optional, toggled per network ("Router access" on/off). Everything else works without it. **OpenWrt first** (rpcd/ubus JSON-RPC: clients, DHCP leases, Wi-Fi clients, nlbwmon per-device traffic, router DNS logs). **TP-Link** best-effort (see research notes). Credentials stored encrypted with Windows DPAPI; recommend a dedicated limited router user.
- **Per-device DNS**: from **router logs** (OpenWrt dnsmasq query log via syslog) for now. No built-in DNS server, no Pi-hole/AdGuard yet.
- **Network watch**: **off by default on every network**; user turns it on per network.
- **Wi-Fi + Ethernet**: both. If Windows location access is off, show exactly which features are unavailable, with a one-click link to the setting.
- **Storage**: SQLite single local file per PC; CSV/Excel export + optional daily CSV; ISP-readable printable report.
- **Speed test**: Quick/Standard/Full with data estimate before start, optional monthly cap, metered-connection skip, scheduled off by default, stop button, adapts to >300 Mbps.
- **Phone alerts**: Telegram, Discord, ntfy, email, webhook — all, per-channel categories.
- **Build**: all phases in one continuous run on a branch, commits per part with tests; one beta release for hands-on testing, then final. Everything tested twice (automated + manual run-through) plus user testing.

### Router research notes
- **OpenWrt**: rpcd exposes ubus over JSON-RPC at `/ubus` (needs `uhttpd-mod-ubus`, included with LuCI) with per-user ACLs in `/usr/share/rpcd/acl.d/`. `nlbwmon` gives per-host traffic (JSON export). dnsmasq query logging (`logqueries`) goes to the system log; router can forward syslog to the PC so nothing is lost when the small RAM log rotates. Block/kick: firewall rules via UCI, Wi-Fi kick/ban via hostapd.
- **TP-Link consumer routers (Archer etc.)**: no official API. The open-source `tplinkrouterc6u` project reverse-engineered the encrypted web login for many Archer/Mercusys models (clients list, reboot, some stats). Firmware updates can break it, and TP-Link's web UI allows one admin session at a time (Network Warden logging in can log you out of the router page).
- **TP-Link Deco**: no official local API; community integrations are read-only device lists (join/leave). Blocking not confirmed.
- **TP-Link Omada**: official Open API (controller 6.4+): clients, traffic, block client. Best TP-Link option.

---

## 0. Why the tool missed your two incidents

Both failures share one root cause: **the "services" checks only open a TCP connection to port 443 on the app's main website** (`discord.com`, `whatsapp.com`, …). That proves almost nothing about the app actually working:

| What broke | What really carries it | Why v1 missed it |
|---|---|---|
| Discord voice | Voice runs over **UDP** to regional voice servers (`*.discord.media`). The website and text chat are TCP/HTTPS. | v1 never sends UDP to Discord. TCP to `discord.com` was fine. |
| WhatsApp / Telegram photos and videos | Media goes to **separate media/CDN servers** (WhatsApp media CDN hosts; Telegram media data centres), not the chat server. | v1 only checks the main site. Messages (and the TCP check) worked while the media servers were blocked, throttled or failing. |

There's also a common blocking technique that a TCP check can't see. The connection opens, but the **TLS handshake is reset based on the site name (SNI)**, or DNS returns a wrong address. v1 would show green.

**Fix (part of 1.1 below): "App experience checks".** Each app gets a small test chain that mirrors what the app really does: DNS (compared against a trusted resolver) → TCP → TLS handshake with the real name → a tiny real request to the media/voice endpoint → UDP reachability where the app uses UDP. The result says *which step* failed ("Telegram media: TLS reset by network — likely blocking"). This is the same approach OONI Probe uses to detect WhatsApp/Telegram/Signal blocking.

---

## 1. Fixes to existing code

| # | Fix | Plan |
|---|---|---|
| F1 | Data lost on quit | Graceful shutdown: close every target's in-progress minute, drain the write queue, flush, then exit. Same on Windows logoff/shutdown (`WM_QUERYENDSESSION`). |
| F2 | Event-file race / baseline race | All file writes go through the store with one lock. Writes are atomic (temp file + rename). Mostly disappears with SQLite (F4). |
| F3 | Office vs home mixed up | Network identity = **ISP (from public IP → ASN) + router identity (gateway MAC address)**. Display name = what you suggested: ISP name + device name, e.g. **"AmberIT · TP-Link Archer C6"** or **"AmberIT · Wi-Fi Office5G"**. The router model comes from UPnP/mDNS when it advertises one, otherwise MAC vendor; Wi-Fi uses the network name. Rename still works. Old baselines are migrated. |
| F4 | Slow 30-day charts | Move storage to **SQLite** (pure-Go driver, no installer, single `netpulse.db` file) with per-minute data plus automatic hourly/daily summaries. 30-day charts read ~720 rows instead of ~100 MB of CSV. **CSV export stays** (dashboard button + an optional "also write daily CSV" setting) for Excel. Existing CSV history is imported on first start. |
| F5 | Bangladesh-specific text | Auto-detect country from the public IP. Wording comes from a small per-country glossary ("IIG" in Bangladesh, "international transit" elsewhere). No country names hard-coded in alerts. |
| F6 | Tests | See "What 'no tests' means" in chat. Add automated tests for the diagnosis logic, statistics, parsers (fuzzed), storage and report maths, run automatically on GitHub for every change. |
| F7 | Small cleanups | Graceful web-server shutdown, dead code, silent data drops logged, closing events for removed groups. |

---

## 2. New features (your list + the 7 ideas)

### 2.1 App experience checks (fixes your incidents 1 and 2)
- Per-app test chains for Discord (incl. **voice UDP**), WhatsApp (chat, **media upload/download servers**, calls), Telegram (**all data centres + media**), Messenger, Signal, Zoom/Teams/Meet (UDP media ports), YouTube/Netflix video CDN, Steam/game UDP, Google Drive/OneDrive upload endpoints.
- **Blocking/tampering detection**: DNS answer compared with DNS-over-HTTPS from Cloudflare/Google; TLS SNI reset detection; HTTP injected-page detection. Verdicts: *works / slow / failing at step X / likely blocked by network*.
- **Official status-page check**: when an app fails, NetPulse checks its public status page (Discord, Cloudflare, etc.) so it can say "Discord is having an outage — not your internet".
- Hostname lists are kept in a data file that can update with NetPulse releases (apps change servers).

### 2.2 Country-aware targets (your item 6)
- Remove the hard-coded Amber IT / DOT targets.
- On first run, and when the network changes: detect country + your ISP (ASN) → build:
  - **Your ISP's own servers** (Speedtest servers hosted by your ISP, its first public router hop).
  - **Top ISPs in your country**: population data from APNIC per-network user estimates, with ping targets from ISP-hosted speed-test servers and RIPE Atlas anchors in-country.
  - **Your ISP's upstreams / international gateways (IIG in BD)**: found automatically from routing data (RIPEstat upstream neighbours) and traceroutes.
  - **National exchange / domestic CDN caches** (Google, Facebook, Akamai, Netflix caches inside the country) — tells "domestic OK, international bad" apart.
- You can override the country, pin or remove any auto target.

### 2.3 Much bigger target catalogue (your item 5)
A built-in, searchable catalogue you tick from in Settings, grouped like:
- **Regions/cities**: RIPE Atlas anchors (several hundred stable servers built to be pinged) + cloud regions (AWS, Azure, Google Cloud, Oracle, DigitalOcean, Vultr, Linode, Hetzner, OVH) on every continent.
- **DNS**: Cloudflare, Google, Quad9, OpenDNS, AdGuard, NextDNS, ISP resolvers; plain DNS **and** DNS-over-HTTPS/TLS.
- **CDNs**: Cloudflare, Akamai, Fastly, CloudFront, Google, Facebook (FNA), Netflix Open Connect.
- **Apps**: messaging, calls, social, streaming, work (M365, Google Workspace, Slack, Zoom, Teams), developer (GitHub, npm, Docker Hub), cloud storage, banking/payment gateways (optional, country-aware: bKash/Nagad/SSLCommerz in BD).
- **Games**: Steam/Valve relays, Riot (Valorant/LoL), Epic/Fortnite, PUBG, Battle.net, Xbox Live, PlayStation Network, EA, Mobile Legends/Free Fire regional servers — with region choice.
- Custom targets as today (ICMP/TCP/UDP/DNS/HTTP/TLS + app-chain).

### 2.4 Monitoring profiles — "graphics presets" (your item 3)
One slider in Settings, with live data-per-hour shown under each, and a **Custom** state if you tweak anything:

| Profile | What it does | ≈ data / hour* | ≈ / month |
|---|---|---|---|
| **Minimum** | Router, ISP, 3 edges, DNS every 10–30 s. Outage detection only. | ~1 MB | ~0.7 GB |
| **Low** | + 1 target per region, core apps every 5 min, traces every 2 h. | ~2.5 MB | ~1.8 GB |
| **Balanced** ★ recommended | Router 1 s, ISP/edges 3 s, regions 5–10 s, app chains every 2–5 min (UDP voice every 2 min), domestic vs international split, traces every 30 min + on problems, weekly auto speed test off by default. | ~6 MB | ~4.5 GB |
| **High** | Faster everything, more regions/cities, app chains every 60 s, continuous per-hop (MTR) on 2 key routes. | ~15 MB | ~11 GB |
| **Hardcore** | Everything at max: 1 s ICMP to all regions, full catalogue, continuous MTR on all regions, app chains every 30 s. For fault hunting, not 24/7. | ~40 MB+ | ~30 GB |

\*Estimates; the real meter in the dashboard shows actual use. Speed tests are counted separately.
**Why Balanced**: it already catches every problem *type* (outage, ISP, international, DNS, app, voice/UDP, media), and detects it within ~20–60 s. Higher tiers mostly add detail and speed of detection, not new problem types.
Also: an **"Auto-boost"** option: run Balanced normally, jump to High for 15 minutes when a problem starts (catch detail when it matters, without paying for it 24/7).

### 2.5 Charts & history (ideas 3 + your item 7)
- SmokePing-style latency band (min / median / 95th percentile, loss as colour).
- **Hour × weekday heatmap** per layer ("bad every evening 8–11 pm").
- History "What to show": **Recommended** button (router + ISP + nearest edge + your worst region + apps with problems) and **Reset** (back to recommended). Selections remembered.
- Compare two periods / two networks side by side.

### 2.6 Speed test v2 (idea 4 + your item 8)
- **Multiple servers & providers**: Cloudflare, **M-Lab NDT7** (open, official Go library), **LibreSpeed** servers, **your ISP's / in-country** servers, and an optional international server, so you see **domestic vs international speed** separately (where ISPs usually throttle).
- **More checks per test**: single-stream vs multi-stream (reveals per-connection throttling), latency under load for download and upload separately, **Responsiveness (RPM)** per the IETF method Apple uses, packet loss under load, speed stability (variation), DNS under load, idle vs loaded jitter.
- **ISP report card**: enter your plan speed → % of plan delivered, by time of day, pass/fail per day.
- Modes: Quick (~30 s, ~1 server), Full (~2–3 min, all servers), with **data use shown before starting**, and an optional monthly data cap that blocks scheduled tests.

### 2.7 Reports v2 (your item 9 + my additions)
- Date range **and daily time window** (e.g. every day 19:00–23:00 over the last 30 days).
- **Problems only** filter; filter by severity, layer (local/ISP/international/apps), network.
- My additions:
  - **Plain-language summary at top** ("In 30 days: 14 outages, 3 h 20 m down; evenings 7–11 pm had 4× more packet loss; speed was below 50% of plan on 9 days").
  - **Evening vs rest-of-day comparison** (the classic congestion proof).
  - Traceroutes from each incident embedded, so the ISP sees where it broke.
  - **Your notes** on events ("router restarted", "ISP ticket #4821") included.
  - Uptime % / SLA line, speed results vs plan.
  - **Evidence pack**: one ZIP (PDF-ready report + CSV + traces).
  - Optional weekly summary sent to your phone (Telegram/email).

### 2.8 Phone alerts (idea 1)
Telegram bot, Discord webhook, ntfy, email (SMTP), generic webhook. Outage alerts are queued and sent when the internet returns ("You were offline 14:02–14:19 (17 min)"). Per-channel choice of which categories. Test button.

### 2.9 Continuous per-hop tracking (idea 2)
MTR-style rolling per-hop loss/latency for selected routes (count set by profile), shown as a live hop table and stored, so reports show **which hop / which network** starts dropping.

### 2.10 Wi-Fi awareness (idea 6)
Signal strength, link rate, channel/band, access-point changes (roaming), disconnect reasons; warns "Wi-Fi signal weak" or "crowded channel" as its own layer, separate from router problems.
Note: Windows 11 24H2+ only lets apps read Wi-Fi details if **Settings → Privacy → Location → "Let desktop apps access your location"** is on. NetPulse would detect this and explain it.

### 2.11 Connections & firewall (your item 4)
Researched simplewall, Portmaster, TinyWall, Fort, Windows Firewall Control:
- **See**: live list of every connection per app: app icon/name, remote address, **who owns it** (company/ISP via ASN), country, hostname, protocol, port, data sent/received, since when. Group by app or by destination. History of "what connected where".
- **Control**:
  - **Close** a live connection (one click).
  - **Block / allow an app** (internet entirely, or only certain addresses/countries), temporary (1 h / until restart) or permanent.
  - Optional **"new app wants internet" notification** (allow / block / allow once), like simplewall.
  - Optional blocklists (telemetry/ads/malware).
- **How**: uses the **built-in Windows Defender Firewall** (rules in a "NetPulse" group). This is safe and visible in Windows, and uninstalling NetPulse removes them cleanly. No kernel driver (the Portmaster way is heavier and riskier).
- **Needs administrator rights** for close/block (see question). Viewing works without.

### 2.12 Network watch: devices on your network (your item 10)
What a PC can do **on its own** (no router changes):
- Device list: IP, MAC, maker (from MAC), name (from mDNS/NetBIOS/UPnP/DHCP hints), type guess (phone/TV/camera/PC), first/last seen.
- **Alerts: new device joined, device left, unknown device, device changed IP**, router MAC changed (possible spoofing).
- Phones sleeping can look like "left" — NetPulse will use a grace period to avoid false alarms.

What needs **the router's help** (a PC alone can't see other devices' traffic or DNS on a modern switched network):
- **Per-device data usage** → read from the router (UPnP, SNMP, or the router's own API — OpenWrt, MikroTik, ASUS/Merlin, UniFi, TP-Link Omada…).
- **Per-device DNS ("who looked up what")** → NetPulse acts as the network's DNS server (router hands out the PC's address), or reads from Pi-hole / AdGuard Home if you run one.
  - ⚠ if NetPulse is the DNS server and the PC is off, every device loses internet unless the router has a backup DNS. That's why a Pi/always-on box is better for this (see headless mode).

Not planned: ARP spoofing / "man-in-the-middle" tricks to see others' traffic. They disrupt networks, set off security tools and are not appropriate on an office network.

**Office use**: per-network switches. Network watch and the connection/DNS features can be turned off for "Office" networks by default, since scanning or monitoring a work network may break IT policy.

### 2.13 Platform & project
- `/metrics` endpoint for Prometheus/Grafana (idea 5).
- **Headless Linux/Docker/Raspberry Pi mode** (idea 5). Requires splitting Windows-only parts behind interfaces. Big; proposed as a later phase.
- **Update check** (notify, never auto-install), **automatic builds + GitHub Releases**, notes on events (idea 7).
- **Rename** (see names in chat). GitHub redirects the old URL automatically.

### 2.14 More of my recommendations
- **Captive portal / login page detection** (hotel/office Wi-Fi).
- **DNS-over-HTTPS/TLS health** and DNSSEC validation check.
- **IPv4 vs IPv6 parity** per app (broken IPv6 causes "some apps slow").
- **"Is it this PC?" checks**: Wi-Fi/Ethernet power saving, driver resets, VPN/proxy, high CPU or another app hogging upload (from the connections view: "OneDrive is uploading 18 Mbps").
- **Timeline view**: one scrollable day showing link, router, ISP, regions, apps, devices joining, your notes and speed tests together. Best single view for "what happened at 9 pm?".
- **Dashboard sign-in option** + optional LAN access (view from phone on home Wi-Fi), off by default.
- **Privacy mode** for sharing reports (hides public IP/MACs).

---

## 3. Proposed build order (each phase ends with a release)

1. **Foundation**: install Go here; tests + GitHub Actions + Releases; SQLite storage & CSV import; F1–F7; network identity; rename.
2. **Detection**: app experience checks (Discord voice, WhatsApp/Telegram media), blocking detection, status pages, country-aware targets, catalogue, profiles, continuous MTR.
3. **Evidence**: charts/heatmap, history recommended/reset, speed test v2 + report card, reports v2, notes, timeline.
4. **Alerts & integrations**: phone alerts, `/metrics`, update check.
5. **Your PC & network**: Wi-Fi layer, connections + firewall, network watch (devices), router integrations, DNS-per-device.
6. **Headless Linux/Docker mode** (if wanted).

## Sources consulted
- OONI Probe (WhatsApp/Telegram/Signal blocking tests): https://ooni.org
- Discord voice connections (UDP voice, `discord.media`): https://docs.discord.com/developers/topics/voice-connections
- Windows 11 24H2 Wi-Fi location gating: https://learn.microsoft.com/windows/win32/nativewifi/wi-fi-access-location-changes
- simplewall: https://github.com/henrypp/simplewall · Portmaster vs simplewall: https://safing.io/blog/2022/04/11/portmaster-vs-simplewall/ · Minimal Firewall: https://github.com/deminimis/minimalfirewall
- NetAlertX (device join/leave): https://github.com/jokob-sk/NetAlertX · Pi.Alert: https://github.com/pucherot/Pi.Alert
- M-Lab ndt7 Go client: https://github.com/m-lab/ndt7-client-go
- IETF Responsiveness (RPM): https://datatracker.ietf.org/doc/draft-ietf-ippm-responsiveness/
- APNIC users-per-network estimates: https://labs.apnic.net/?p=526
