// Thin client for the local Network Warden API. Every write carries the
// X-Network-Warden header, which the server requires (blocks cross-site requests).

export class ApiError extends Error {
  status: number
  constructor(status: number, msg: string) {
    super(msg)
    this.status = status
  }
}

async function handle<T>(r: Response): Promise<T> {
  if (r.status === 401) {
    window.dispatchEvent(new CustomEvent('nw-auth-required'))
  }
  const ct = r.headers.get('content-type') || ''
  const body = ct.includes('json') ? await r.json() : await r.text()
  if (!r.ok) throw new ApiError(r.status, (body && (body as any).error) || String(body) || r.statusText)
  return body as T
}

export function get<T = any>(path: string, params?: Record<string, any>): Promise<T> {
  return fetch(path + qs(params), { credentials: 'same-origin' }).then((r) => handle<T>(r))
}

export function post<T = any>(path: string, body: any = {}): Promise<T> {
  return fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Network-Warden': '1' },
    body: JSON.stringify(body),
  }).then((r) => handle<T>(r))
}

export function del<T = any>(path: string, params?: Record<string, any>): Promise<T> {
  return fetch(path + qs(params), { method: 'DELETE', credentials: 'same-origin', headers: { 'X-Network-Warden': '1' } }).then((r) => handle<T>(r))
}

export function qs(params?: Record<string, any>): string {
  if (!params) return ''
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '' || v === false) continue
    p.set(k, Array.isArray(v) ? v.join(',') : v === true ? '1' : String(v))
  }
  const s = p.toString()
  return s ? '?' + s : ''
}

// ---------- types (mirror the Go structs) ----------

export type Level = 'ok' | 'warn' | 'bad' | 'down' | 'gone' | 'unknown' | 'off'

export interface Stats { n: number; lost: number; loss: number; avg: number; min: number; max: number; p95: number; jitter: number; last: number }
export interface TargetView {
  id: string; name: string; group: string; method: string; host: string; port?: number; enabled: boolean; auto: boolean; tier: number
  note?: string; status: Level; detail: string; stats: Stats; baseline: number; spark: [number, number][] | null; ip?: string
  failingSince?: number; outside?: OutsideView
}
export interface OutsideProbe { country: string; city?: string; network?: string; asn?: number; ok: boolean; detail?: string }
export interface OutsideView { verdict: 'down' | 'gone' | 'country' | 'elsewhere' | 'unknown'; at: number; explain: string; probes: OutsideProbe[] }
export interface LayerStatus { id: string; name: string; role: string; level: Level; summary: string; avg: number; loss: number; jitter: number; count: number; bad: number }
export interface Group { id: string; name: string; role: string; enabled: boolean; intervalSec: number }
export interface GroupView extends Group { layer: LayerStatus }
export interface Diagnosis { level: Level; headline: string; detail: string; where: string; also: string[] | null; layers: LayerStatus[]; link: LayerStatus; boosted: boolean }
export interface WiFi {
  present: boolean; connected: boolean; locationBlocked: boolean; interface: string; ssid: string; bssid: string; signalPct: number; rssi: number
  channel: number; bandGHz: number; phy: string; rxMbps: number; txMbps: number; security: string; widthMHz?: number; center?: number; neighbours?: WiFiAP[]
}
export interface NetState {
  key: string; name: string; autoName: string; kind: string; isp: string; asn: string; asName: string; country: string; countryName: string
  glossary: { country: string; gateway: string; gatewayShort: string }; publicIp: string; colo: string; loc: string; gatewayMac: string; ssid?: string
  ipv6: string; ipv6Note: string; nat: { checked: boolean; type: string; detail: string; mappedIp: string; cgnat: string; cgnatNote: string }
  mtu: number; mtuNote: string; dnsHijack: string; dnsHijackNote: string; captive: string; captiveNote?: string; doh: string; dohNote: string; ispHop: string; metered: string
}
export interface Adapter {
  found: boolean; name: string; description: string; kind: string; up: boolean; linkMbps: number; ipv4: string[]; ipv6Global: string[]; gateway: string; dns: string[]
  vpn: boolean; mac: string; rxMbps: number; txMbps: number; errPerMin: number; linkChanges: number
}
export interface AppResult { checkId: string; name: string; status: string; step?: string; kind?: string; ms: number; lossPct?: number; detail: string; ip?: string; at: number }
export interface AppState { id: string; name: string; category: string; status: string; headline: string; detail: string; results: AppResult[]; statusPage?: { indicator: string; description: string; degraded?: string[]; incident?: string }; at: number; since?: number }
export interface EventT { id: number; t: number; level: string; kind: string; key?: string; layer?: string; title: string; detail?: string; durMs?: number; network?: string; data?: any; notes?: Note[] }
export interface Note { id: number; t: number; eventId?: number; network?: string; text: string }
export interface SpeedProgress { phase: string; fraction: number; liveMbps: number; liveMs: number; dataMB: number }
export interface RouteSpeed { route: 'isp' | 'exchange' | 'cache' | 'intl'; server: string; note?: string; mbps: number }
export interface SpeedPhase { server: string; provider: string; domestic: boolean; route?: string; note?: string; direction: string; streams: number; mbps: number; loadedMs: number; loadedP90Ms: number; lossPct: number; stability: number; bytes: number; limited?: boolean; seconds?: number; short?: boolean; error?: string }
export interface SpeedResult {
  at: number; network: string; mode: string; trigger: string; downMbps: number; upMbps: number; singleMbps?: number; domesticDownMbps?: number; intlDownMbps?: number
  idleMs: number; idleJitterMs: number; downLoadedMs: number; upLoadedMs: number; bloatMs: number; grade: string; rpm: number; rpmLabel: string; lossUnderLoadPct: number
  stability: number; noLoadVerdict?: boolean; planPct?: number; dataMB: number; phases: SpeedPhase[]; routes?: RouteSpeed[]; stopped?: boolean; error?: string; legacy?: boolean
}
export interface SpeedView { running: boolean; progress: SpeedProgress; last?: SpeedResult; monthMB: number; capMB: number; estimateMB: Record<string, number>; metered: string }
export interface Usage { thisHourMB: number; lastHourMB: number; todayMB: number; monthMB: number; byCategoryTodayMB: Record<string, number>; estimateMBPerHour: number }
export interface PCFinding { id: string; level: string; title: string; detail: string }
export interface WiFiAP { ssid: string; bssid: string; rssi: number; signalPct: number; channel: number; bandGHz: number; widthMHz: number; center?: number; phy?: string; secured: boolean; mine?: boolean }
export interface ChannelLoad { channel: number; load: number; networks: number; dfs?: boolean; yours?: boolean }
export interface BandAnalysis { bandGHz: number; channels: ChannelLoad[]; networks: number; current?: number; currentLoad?: number; best?: number; bestLoad: number; advice?: string }
export interface WiFiSample { t: number; signal: number; rssi: number; rx: number; tx: number; ch: number; band: number; roamed?: boolean }
export interface WiFiPage {
  info: WiFi; location: { global: string; desktopApps: string }
  analysis: { bands: BandAnalysis[]; tips?: string[] }; history: WiFiSample[]; scanAt?: number; scanError?: string
}
export interface Checks { wifi: WiFi; location: { global: string; desktopApps: string }; wifiCrowding?: string; thisPc: PCFinding[] | null; ipv6Parity?: string }
export interface NetworkPrefs { name?: string; kind: string; watch: boolean; routerAccess: boolean; router: RouterPref; plan: ISPPlan }
export interface ISPPlan {
  isp?: string; name?: string; customerId?: string; downMbps?: number; upMbps?: number; contention?: number
  localMbps?: number; cacheMbps?: number; uptimePct?: number; price?: number; currency?: string
  ipv4?: '' | 'public' | 'shared'; ipv6?: '' | 'static' | 'dynamic' | 'none'; support?: string
}
export interface RouterPref { type: string; address: string; username: string; password?: string; insecureTLS: boolean; siteId?: string; clientId?: string; syslog: boolean }
export interface State {
  version: string; now: number; started: number; paused: boolean; setupDone: boolean; preset: string; diag: Diagnosis; net: NetState; adapter: Adapter
  checks: Checks; groups: GroupView[]; targets: TargetView[]; apps: AppState[] | null; speed: SpeedView; usage: Usage; events: EventT[]; update?: { available: boolean; latest?: string; url?: string }; whatsNew?: string
  memMB: number; dbMB: number; droppedWrites: number; lan?: LanView | null; netPrefs: NetworkPrefs; activeIssues: { key: string; level: string; title: string; since: number; eventId: number }[] | null
  helper: { installed: boolean; running: boolean; version?: string; error?: string; strict: boolean; pendingRevert?: number }
}
export interface Device {
  mac: string; ip: string; name: string; customName?: string; vendor: string; kind: string; firstSeen: number; lastSeen: number; online: boolean; known: boolean
  ips?: string[]; hostnames?: string[]; rxBytes?: number; txBytes?: number; source?: string; wifi?: boolean; signal?: number; band?: string; randomMac?: boolean
}
export interface RouterStatus { type: string; ok: boolean; error?: string; model?: string; at?: number; clients?: number; traffic: boolean; dns: boolean; note?: string }
export interface LanView { enabled: boolean; scanning: boolean; lastScan: number; devices: Device[] | null; router?: RouterStatus | null; subnet?: string }

export interface Preset { id: string; name: string; description: string; tier: number; recommended?: boolean; mbPerHour: number; targets: number; apps: number }
export interface Series { id: string; name: string; group: string; points: (number | null)[][]; res: string }
export interface HeatCell { day: number; hour: number; avg: number; loss: number; n: number }
export interface Summary {
  from: number; to: number; uptimePct: number; downtimeMin: number; outages: number; longestMin: number; issues: number; byLayer: Record<string, number>
  worstHour: number; eveningLatMs: number; restLatMs: number; eveningLossPct: number; restLossPct: number; speedTests: number; medianDownMbps: number
  medianUpMbps: number; planMbps: number; planPct: number; grade: string; text: string; bullets: string[]
}
export interface Hop { ttl: number; ip: string; host: string; asn: string; asName: string; cc: string; sent: number; recv: number; loss: number; avg: number; best: number; worst: number }
export interface TraceResult { targetId: string; targetName: string; dest: string; at: number; reason: string; reached: boolean; hops: Hop[]; asPath: string[]; summary: string; durationMs: number }
export interface MTRSnap { name: string; dest: string; reached: boolean; rounds: number; pathAt: number; hops: { ttl: number; ip: string; host?: string; asn?: string; asName?: string; sent: number; recv: number; lossPct: number; last: number; avg: number; best: number; worst: number }[]; firstBadHop: number; verdict: string }

export interface Channel {
  id: string; kind: string; name: string; enabled: boolean; levels: string[]; categories: string[]
  botToken?: string; chatId?: string; url?: string; server?: string; topic?: string; token?: string
  smtpHost?: string; smtpPort?: number; username?: string; password?: string; from?: string; to?: string
}

// ---- Data usage per app (needs the helper) ----
export type UsageClass = 'isp' | 'country' | 'intl' | 'lan' | 'unknown'
export interface AppUsageItem { app: string; name: string; rx: number; tx: number; byClass: Partial<Record<UsageClass, number>> }
export interface DayUsage { day: number; byClass: Partial<Record<UsageClass, number>> }
export interface AppUsageView {
  available: boolean
  enabled: boolean
  reason?: 'needs-helper' | 'helper-stopped' | 'helper-old'
  since: number
  apps: AppUsageItem[]
  totals: Partial<Record<UsageClass, number>>
  days: DayUsage[]
  ranges?: string
  lastAt?: number
}

// ---- DNS blocking on this PC (needs the helper) ----
export interface DNSListStatus { id: string; name: string; rules: number; updated?: number; error?: string }
export interface DNSStatus {
  enabled: boolean
  running: boolean
  pausedUntil?: number
  rules: number
  lists: DNSListStatus[]
  adapters: string[]
  upstreams: string[]
  fallback?: boolean
  loading?: boolean
  watching: boolean
  error?: string
  queries: number
  blocked: number
  conflict?: string
}
export interface CustomList { name: string; url: string; on: boolean }
export interface DNSBlockCfg { lists: string[]; custom: CustomList[]; allow: string[]; block: string[] }
export interface BlockListInfo { id: string; name: string; desc: string; category: 'ads' | 'security' | 'content'; url: string; source: string; size: string }
export interface BlockedName { name: string; list: string; n: number }
export interface BlockingApp { app: string; name: string; n: number; names: BlockedName[] }
export interface BlockingView {
  available: boolean
  reason?: 'needs-helper' | 'helper-stopped' | 'helper-old'
  status: DNSStatus | null
  config: DNSBlockCfg
  catalogue: BlockListInfo[]
  queries: number
  blocked: number
  days: [number, number, number][]
  top: BlockedName[]
  apps: BlockingApp[]
}
