// Formatting helpers shared by all pages.

export function ms(v: number | null | undefined, digits = 0): string {
  if (v === null || v === undefined || v <= 0 || !isFinite(v)) return '–'
  if (v < 10 && digits === 0) return v.toFixed(1) + ' ms'
  return v.toFixed(digits) + ' ms'
}

export function pct(v: number | null | undefined, digits = 0): string {
  if (v === null || v === undefined || !isFinite(v)) return '–'
  return v.toFixed(v > 0 && v < 1 && digits === 0 ? 1 : digits) + '%'
}

export function mbps(v: number | null | undefined): string {
  if (!v) return '–'
  return v >= 100 ? v.toFixed(0) + ' Mbps' : v.toFixed(1) + ' Mbps'
}

export function mb(v: number | null | undefined): string {
  if (v === null || v === undefined) return '–'
  if (v >= 1000) return (v / 1000).toFixed(1) + ' GB'
  if (v >= 10) return v.toFixed(0) + ' MB'
  return v.toFixed(1) + ' MB'
}

export function bytes(v: number | null | undefined): string {
  if (!v) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (v >= 1000 && i < u.length - 1) {
    v /= 1000
    i++
  }
  return v.toFixed(v >= 10 || i === 0 ? 0 : 1) + ' ' + u[i]
}

export function dur(msec: number): string {
  const s = Math.round(msec / 1000)
  if (s < 60) return s + 's'
  if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's'
  if (s < 172800) return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm'
  return Math.floor(s / 86400) + 'd ' + Math.floor((s % 86400) / 3600) + 'h'
}

export function ago(t: number, now = Date.now()): string {
  const d = now - t
  if (d < 45_000) return 'just now'
  if (d < 3_600_000) return Math.round(d / 60_000) + ' min ago'
  if (d < 86_400_000) return Math.round(d / 3_600_000) + ' h ago'
  return Math.round(d / 86_400_000) + ' days ago'
}

export function time(t: number): string {
  return new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

export function dateTime(t: number): string {
  const d = new Date(t)
  const today = new Date()
  const same = d.toDateString() === today.toDateString()
  return same
    ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

export function levelLabel(l: string): string {
  return ({ ok: 'Good', warn: 'Degraded', bad: 'Bad', down: 'Down', gone: 'Name gone', unknown: 'Waiting', off: 'Off', info: 'Info', slow: 'Slow', fail: 'Not working', blocked: 'Blocked', outage: 'Service outage' } as Record<string, string>)[l] ?? l
}

export function levelClass(l: string): string {
  switch (l) {
    case 'ok':
      return 'ok'
    case 'warn':
    case 'slow':
      return 'warn'
    case 'bad':
    case 'down':
    case 'gone':
    case 'fail':
    case 'blocked':
      return 'bad'
    case 'outage':
      return 'warn'
    case 'info':
      return 'info'
  }
  return 'muted'
}

// toLocalInput converts unix ms to the value of an <input type="datetime-local">.
export function toLocalInput(t: number): string {
  const d = new Date(t)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

export function fromLocalInput(v: string): number {
  return v ? new Date(v).getTime() : 0
}

export const layerNames: Record<string, string> = {
  link: 'This PC', lan: 'Router & Wi-Fi', wifi: 'Wi-Fi', isp: 'ISP', edge: 'Upstream', dns: 'DNS', web: 'Websites', region: 'International', app: 'Apps', game: 'Games', other: 'Other', device: 'Devices', security: 'Security',
}

// Splits "plain **bold** and `code`" into parts for safe rendering (no HTML).
export function inlineParts(s: string): { text: string; bold?: boolean; code?: boolean }[] {
  const out: { text: string; bold?: boolean; code?: boolean }[] = []
  const re = /\*\*(.+?)\*\*|`([^`]+)`/g
  let last = 0
  for (let m; (m = re.exec(s)); ) {
    if (m.index > last) out.push({ text: s.slice(last, m.index) })
    out.push(m[1] !== undefined ? { text: m[1], bold: true } : { text: m[2], code: true })
    last = re.lastIndex
  }
  if (last < s.length) out.push({ text: s.slice(last) })
  return out
}
