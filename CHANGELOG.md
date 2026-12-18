# What's new in Network Warden

Newest version first. Each version lists what's **new**, what's **fixed** and what **changed**, in plain words. This file is also shown inside the app (sidebar → What's new) and used for the release notes on GitHub.

## 2.0.0-beta.4 — December 18, 2026

### New
- **Switch to a newer copy:** if you start a newer Network Warden while an older one is running (for example after downloading it by hand), it asks whether to switch. The old copy saves everything and closes, and the new one takes over. Before, the old copy's dashboard just opened.

- **Technical details for your ISP:** every problem now records the servers that were tested when it started: name, IP address, protocol and port, how many tries were lost, and the reply time compared with normal. A traceroute is captured too, now also for app problems (like Discord voice). Reports show both under each problem, and the Excel/CSV export has a "technical details" column. Problems from before this version don't have them.
- **Your router's name:** networks are named after your ISP and your router's brand, e.g. "Dot Internet · Cudy router", asked from the router itself where it supports it (UPnP) or taken from the public list of device makers. This can be turned off in Settings. When the brand isn't known, the name is just your ISP, as in version 1.

### Fixed
- **Full speed tests are really full:** with the automatic data limit, a Full test now runs every measurement for its whole time (the data it will use is shown before it starts). It keeps the 1.2 GB limit on metered connections such as a phone hotspot. Before, on fast lines every measurement stopped after a second or two.
- **No more fake "loss under load":** a measurement only a few seconds long (about a dozen pings) can't tell one unlucky ping from a real problem, so it no longer judges loss and stability. It shows "too short to judge" instead of numbers like 8.3%.
- After updating, the Overview could still say an *older* version "is available" (left over from a check made before the update).

## 2.0.0-beta.3 — December 18, 2026

### New
- **Updates install themselves:** when a new version is out, press **Download and install** on the About page (or **Install it** on the Overview). Network Warden downloads it from its GitHub release, checks it against the release's checksum, and restarts into it. Your settings and history stay. If the new version doesn't start, the previous one is put back and you're told. Nothing is downloaded until you press the button. (Updating from beta 2 to this version still has to be done by hand, once.)

## 2.0.0-beta.2 — December 18, 2026

### New
- **Search everything:** press Ctrl+K (or /) anywhere, or use the box on the Settings page. Find any page, setting, server, app or device, even with everyday words like "autostart" or "discord". Choosing a result opens it and highlights it.
- **Send feedback from the app:** report a bug, suggest an idea or share feedback. Network Warden fills in a GitHub issue for you, with optional app information that contains nothing personal.
- **What's new:** this page. After each update, a banner tells you what changed.
- **Your connection in reports:** reports now show your internet provider and network number (AS), public IPv4 and IPv6 addresses, the ISP's first router, connection type, router, DNS servers, whether your address is shared with other customers (CGNAT), and every address change during the report period, so your ISP can find your line. Privacy mode leaves the addresses out.
- **Is it me or the server?** When a server keeps failing, Network Warden asks public test points in your country and abroad (Globalping) whether they can reach it. You'll see "Down for everyone", "Fails from your country only" or "Works for others", and servers that are down for everyone no longer make your network look bad. It runs a few times a day at most, or when you press **Check from outside**; switch it off under Settings → Data & privacy.
- **Removed servers are recognised:** a server whose name no longer exists shows as "Name gone" and doesn't count against your connection.
- **Your internet plan:** under Network, enter what you pay for: speed, sharing ratio (like 1:8), speed inside your country and to caches, uptime, IPv4/IPv6, price, customer ID. Every field is optional.
- **Plan vs reality in reports:** each promise next to what was measured, with the guaranteed minimum from the sharing ratio, and a ready-to-send message for your ISP listing only what fell short.
- **Speed by route:** the full speed test measures inside your ISP, your country's internet exchange (like BDIX), content caches (Google) and abroad separately, and says who actually served each one.
- **Wi-Fi analyzer (new Wi-Fi page):** your signal and link speed over the last 24 hours, every nearby network with its channel, width and standard, how crowded each channel is (stronger neighbours count more), and the quietest channel for your router on each band, including radar-sharing (DFS) channels on 5 GHz. It also tells you when your router's faster 5 GHz network is in reach or a 40 MHz 2.4 GHz channel is causing trouble. Your own router's other radios and mesh points aren't counted as interference. Scans only run when you press "Scan now", since scanning can briefly add lag.
- **Data use per app (new Data usage page):** how much each app downloads and uploads today, this week or this month, and where it goes: inside your ISP (including the Google, Facebook or Netflix caches it hosts), elsewhere in your country through the local exchange (like BDIX), abroad, or your own network. Handy for seeing whether torrents or downloads use local or international bandwidth. You're told when an app suddenly uses far more than usual. Needs the helper service (one administrator approval); everything is counted and sorted on this PC.
- **Blocking (new page):** block ads, trackers, malware and scam sites for every app and browser on this PC, with optional lists for adult sites, gambling and social media. See how much was blocked, which apps tried, check whether a site is blocked, and allow it in one click. Add your own lists, an always-allow list and an always-block list. Pause for 10 minutes or an hour. Works alongside AdGuard. It runs in the helper service, so it keeps working while this window is closed, and turning it off (or removing the helper) puts your previous DNS setting back. Lists update daily; no lookup ever leaves this PC except to your normal DNS server.
- **IPv6 prefix tracking:** you'll see when your ISP gives your router a new IPv6 range (Windows also changes its own temporary addresses daily; those aren't counted).

### Fixed
- Discord and webhook alerts couldn't be saved: the address was asked for again even though the test message worked.
- Slow checks (websites every 2 minutes) turned red after a single missed answer. One miss now shows as degraded; two make it bad.
- Upload speeds could be reported far too high (even above your network card's speed) because data waiting in Windows' send buffer was counted as sent.
- Privacy mode in reports missed shortened IPv6 addresses like 2001:db8::7.
- Built-in servers that their owners retired were replaced: DigitalOcean's test servers now use its current addresses, and Vultr Osaka and AWS Bahrain were removed. Your settings are updated automatically unless you edited those servers.
- Speed tests skip in-country servers that don't answer, instead of reporting 0 for them.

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
