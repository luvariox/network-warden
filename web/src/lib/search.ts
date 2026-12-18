// Search across the dashboard: pages, settings and live things (servers, apps,
// devices). Each entry says where it lives; `find` is the visible text that
// marks the spot on that page, so search can scroll to it and highlight it.

export interface SearchEntry {
  title: string
  where: string // shown under the title, e.g. "Settings › Alerts"
  path: string // page to open, may include ?tab=
  find?: string // visible text on the page to scroll to
  keywords?: string // extra words people might type
  kind: 'page' | 'setting' | 'server' | 'app' | 'device' | 'action'
}

const S = (tab: string, label: string) => ({ path: '/settings?tab=' + tab, where: 'Settings › ' + label })
const mon = S('monitoring', 'Monitoring level'),
  srv = S('servers', 'Servers'),
  chk = S('checks', 'Checks'),
  apps = S('apps', 'Apps'),
  al = S('alerts', 'Alerts'),
  sp = S('speed', 'Speed test'),
  data = S('data', 'Data & privacy'),
  gen = S('general', 'General')

function e(base: { path: string; where: string }, title: string, find: string, keywords = ''): SearchEntry {
  return { ...base, title, find, keywords, kind: 'setting' }
}

export const staticEntries: SearchEntry[] = [
  // pages
  { kind: 'page', title: 'Overview', where: 'Page', path: '/', keywords: 'home dashboard status now' },
  { kind: 'page', title: 'Apps', where: 'Page', path: '/apps', keywords: 'discord whatsapp telegram zoom steam services' },
  { kind: 'page', title: 'Servers', where: 'Page', path: '/servers', keywords: 'ping latency targets hosts' },
  { kind: 'page', title: 'History', where: 'Page', path: '/history', keywords: 'charts graphs past week month heatmap' },
  { kind: 'page', title: 'Timeline', where: 'Page', path: '/events', keywords: 'events log outages problems notes' },
  { kind: 'page', title: 'Speed test', where: 'Page', path: '/speed', keywords: 'bandwidth mbps download upload bufferbloat' },
  { kind: 'page', title: 'Reports', where: 'Page', path: '/reports', keywords: 'isp complaint evidence export pdf print csv zip' },
  { kind: 'page', title: 'Network', where: 'Page', path: '/network', keywords: 'wifi router lan devices ip dns' },
  { kind: 'page', title: 'Blocking', where: 'Page', path: '/blocking', keywords: 'block ads adblock trackers malware phishing dns blocking pihole adguard adult gambling social media parental allow list whitelist blacklist' },
  { kind: 'page', title: 'Data usage', where: 'Page', path: '/usage', keywords: 'data usage per app bandwidth traffic download upload bdix isp cache international torrent which app' },
  { kind: 'page', title: 'Wi-Fi', where: 'Page', path: '/wifi', keywords: 'wifi wireless signal channel analyzer nearby networks congestion 2.4 5 ghz interference dbm' },
  { kind: 'page', title: 'Firewall', where: 'Page', path: '/firewall', keywords: 'block apps connections helper' },
  { kind: 'page', title: 'Settings', where: 'Page', path: '/settings', keywords: 'options preferences configure' },
  { kind: 'page', title: "What's new", where: 'Page', path: '/whats-new', keywords: 'changelog changes update version release notes history' },
  { kind: 'page', title: 'Send feedback', where: 'Page', path: '/feedback', keywords: 'bug report problem idea suggestion request github issue contact help' },
  { kind: 'page', title: 'About & privacy', where: 'Page', path: '/about', keywords: 'version privacy data what is sent licence' },
  { kind: 'page', title: 'Setup wizard', where: 'Page', path: '/setup', keywords: 'first run start over onboarding' },

  // settings: monitoring
  e(mon, 'Monitoring level', 'graphics settings', 'preset minimum low recommended high maximum data use'),
  e(mon, 'Auto-boost when something goes wrong', 'Auto-boost'),
  e(mon, 'How often each group is checked', 'How often each group is checked', 'interval frequency seconds'),
  e(mon, 'When to call something a problem', 'When to call something a problem', 'thresholds loss jitter latency slow sensitivity'),
  // servers
  e(srv, 'Add a server', 'Add a server', 'new target host ping custom'),
  e(srv, 'All servers', 'All servers', 'enable disable targets list'),
  e(srv, 'Automatic servers', 'Automatic servers', 'router isp dns country steam relays'),
  e(srv, 'Your router', 'Your router', 'gateway'),
  e(srv, 'Servers in your country', 'Servers in your country', 'country national gateway iig'),
  e(srv, 'Game relay servers (Steam)', 'Game relay servers', 'gaming valve'),
  // checks
  e(chk, 'Connection checks', 'Connection checks', 'periodic'),
  e(chk, 'Public IP & ISP check', 'Public IP & ISP', 'address change'),
  e(chk, 'Sign-in page detection', 'Sign-in page detection', 'captive portal hotel'),
  e(chk, 'DNS honesty', 'DNS honesty', 'hijack redirect'),
  e(chk, 'Encrypted DNS (DoH/DoT)', 'Encrypted DNS', 'doh dot private dns'),
  e(chk, 'IPv6 check', 'IPv6'),
  e(chk, 'NAT type', 'NAT type', 'cgnat games calls'),
  e(chk, 'Packet size (MTU)', 'Packet size', 'mtu fragmentation'),
  e(chk, 'Service status pages', 'Service status pages', 'outage statuspage'),
  e(chk, 'Scheduled traceroutes', 'Scheduled traceroutes', 'route path'),
  e(chk, 'Traceroute during problems', 'Traceroute during problems', 'mtr route'),
  e(chk, 'Continuous route health', 'Continuous route health', 'mtr hops'),
  e(chk, 'Wi-Fi signal, band and roaming', 'Wi-Fi signal', 'wireless rssi'),
  e(chk, 'This PC\'s network adapter', 'network adapter', 'cable ethernet link errors'),
  e(chk, '"Is it this PC?" checks', 'Is it this PC', 'vpn proxy power saving'),
  e(chk, 'Data use per app', 'Data use per app', 'usage bandwidth per app traffic bdix'),
  e(chk, "Name networks after the router's brand", "Name networks after the router's brand", 'router name brand network name tp-link tenda'),
  // apps
  e(apps, 'Apps to check', '', 'discord whatsapp telegram zoom teams youtube netflix steam chatgpt'),
  // alerts
  e(al, 'Windows notifications', 'Windows notifications', 'popup toast notify'),
  e(al, 'Notify me about', 'Notify me about', 'categories topics'),
  e(al, 'Tell me when things recover', 'Also tell me when things recover'),
  e(al, 'Quiet hours', 'Quiet hours', 'night do not disturb sleep'),
  e(al, 'Don\'t repeat the same alert', 'Don\'t repeat the same alert', 'cooldown spam'),
  e(al, 'Weekly summary', 'Weekly summary', 'monday digest'),
  e(al, 'Phone & other alerts', 'Phone & other alerts', 'telegram discord webhook ntfy email push mobile'),
  // speed
  e(sp, 'Your plan speed', 'Your plan', 'mbps package subscription paid'),
  e(sp, 'Default speed test', 'Default test', 'quick standard full'),
  e(sp, 'Run speed tests automatically', 'Run tests automatically', 'schedule'),
  e(sp, 'Skip tests on metered connections', 'metered', 'hotspot mobile data'),
  e(sp, 'Data limit per speed test', 'Data limit per test', 'cap mb gb'),
  e(sp, 'Monthly limit for speed tests', 'Monthly limit', 'cap data'),
  e(sp, 'M-Lab (NDT7) servers', 'M-Lab', 'ndt measurement lab'),
  // data & privacy
  e(data, 'How long to keep data', 'How long to keep data', 'retention history delete days'),
  e(data, 'Daily CSV file', 'daily CSV', 'excel spreadsheet export'),
  e(data, 'Hide IP addresses on the dashboard', 'Hide IP addresses', 'screenshot streaming privacy'),
  e(data, 'Hide network names in reports', 'Hide network names', 'privacy'),
  e(data, 'Check for new versions', 'Check for new versions', 'update github'),
  e(data, 'Check failing servers from outside', 'Check failing servers from outside', 'globalping is it me down for everyone outside'),
  e(data, 'Prometheus /metrics endpoint', 'Prometheus', 'grafana metrics'),
  // general
  e(gen, 'Start with Windows', 'Start with Windows', 'autostart boot login startup'),
  e(gen, 'Open the dashboard on start', 'Open the dashboard when', 'browser'),
  e(gen, 'Dashboard port', 'Dashboard port', '8642'),
  e(gen, 'Open the dashboard from other devices', 'other devices on this network', 'lan phone remote access'),
  e(gen, 'Dashboard password', 'Dashboard password', 'login lock sign in'),
  e(gen, 'Run setup again', 'Setup', 'wizard reset'),

  // other pages
  { kind: 'setting', title: 'Your internet plan (speed, sharing ratio, price)', where: 'Network', path: '/network', find: 'Your internet plan', keywords: 'isp plan package mbps contention 1:8 bdix cache uptime customer id complaint' },
  { kind: 'setting', title: 'Router access', where: 'Network', path: '/network', find: 'Router access', keywords: 'openwrt omada tp-link admin login password' },
  { kind: 'setting', title: 'Network watch (devices on this network)', where: 'Network', path: '/network', find: 'Network watch', keywords: 'lan scan devices who is connected' },
  { kind: 'setting', title: 'Settings for this network', where: 'Network', path: '/network', find: 'Settings for this network', keywords: 'rename network plan' },
  { kind: 'setting', title: 'Learn which apps use the internet', where: 'Firewall', path: '/firewall', find: 'Learn which apps', keywords: 'learning' },
  { kind: 'setting', title: 'Tell me when a new app connects', where: 'Firewall', path: '/firewall', find: 'Tell me when a new app', keywords: 'new program alert' },
  { kind: 'setting', title: 'Strict mode', where: 'Firewall', path: '/firewall', find: 'Strict mode', keywords: 'block everything allow list lockdown' },
  { kind: 'setting', title: 'Firewall helper', where: 'Firewall', path: '/firewall', find: 'Firewall helper', keywords: 'install uninstall admin service' },
  { kind: 'action', title: 'Make an ISP report', where: 'Reports', path: '/reports', find: 'What to include', keywords: 'complaint evidence print' },
  { kind: 'action', title: 'Run a speed test', where: 'Speed test', path: '/speed', keywords: 'start test now' },
]

// fold accents/case, split into words
function norm(s: string) {
  return s.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '')
}

// score: every typed word must appear; title matches and word starts count more
export function search(entries: SearchEntry[], q: string, limit = 12): SearchEntry[] {
  const words = norm(q).split(/\s+/).filter(Boolean)
  if (!words.length) return []
  const out: { e: SearchEntry; s: number }[] = []
  for (const en of entries) {
    const title = norm(en.title)
    const rest = norm(en.where + ' ' + (en.keywords ?? ''))
    let s = 0
    for (const w of words) {
      const ti = title.indexOf(w)
      if (ti >= 0) s += ti === 0 || title[ti - 1] === ' ' ? 10 : 6
      else if (rest.includes(w)) s += 3
      else {
        s = -1
        break
      }
    }
    if (s < 0) continue
    if (title === norm(q)) s += 20
    if (en.kind === 'page') s += 1
    out.push({ e: en, s })
  }
  return out.sort((a, b) => b.s - a.s || a.e.title.length - b.e.title.length).slice(0, limit).map((x) => x.e)
}

// After opening a page, wait for `text` to render, then scroll to it and flash it.
export function reveal(text: string | undefined, timeoutMs = 4000) {
  if (!text) return
  const want = norm(text)
  const t0 = Date.now()
  const tick = () => {
    const els = document.querySelectorAll<HTMLElement>('main h1, main h2, main h3, main label, main .field > span, main b, main p.muted')
    for (const el of els) {
      if (norm(el.textContent ?? '').includes(want)) {
        const box = el.closest<HTMLElement>('.toggle-row, .field, .card') ?? el
        box.scrollIntoView({ behavior: 'smooth', block: 'center' })
        box.classList.remove('search-flash')
        void box.offsetWidth
        box.classList.add('search-flash')
        setTimeout(() => box.classList.remove('search-flash'), 2200)
        return
      }
    }
    if (Date.now() - t0 < timeoutMs) setTimeout(tick, 120)
  }
  setTimeout(tick, 60)
}
