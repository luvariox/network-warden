**First beta of Network Warden 2**, a complete rewrite of NetPulse. Please try it and report anything odd on the [issues page](https://github.com/luvariox/network-warden/issues).

### Install
Download `NetworkWarden.exe` and run it. The beta is **not code-signed yet**, so Windows SmartScreen may warn you: choose *More info → Run anyway*. You can verify the file with `SHA256SUMS.txt`.

Coming from NetPulse? Quit NetPulse first. Settings and history are moved over automatically.

### Highlights
- Plain-language diagnosis of where a problem is: this PC, Wi-Fi/router, ISP, international links, DNS or one app
- App checks for Discord (including voice), WhatsApp and Telegram (including media), Zoom, Teams, Steam and more, with blocking detection and status pages
- Country-aware: finds your ISP's upstreams, international gateways and in-country servers
- Monitoring levels (Minimum to Hardcore, Balanced recommended) with data-use estimates and auto-boost
- New dashboard with setup wizard, history bands and heatmap, timeline with notes, reports and evidence packs
- Speed test v2: multiple servers, in-country vs international, latency under load, stability
- Phone alerts (Telegram, Discord, ntfy, email, webhook), queued during outages
- Network watch (off by default), OpenWrt and Omada router access, PC firewall controls with an optional helper service
- Single SQLite file, no data lost on quit or Windows shutdown, CSV export

### Known limitations in this beta
- TP-Link Archer/Mercusys and Deco routers aren't supported yet (network watch still works without router access)
- Blocklists for the firewall are planned, not included yet
- Network watch scans the PC's /24 subnet only
- English only, Windows only
