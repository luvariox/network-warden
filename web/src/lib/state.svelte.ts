// Global reactive state: the live /api/state snapshot (polled), the router, and toasts.
import { get, type State } from './api'

class Live {
  state = $state<State | null>(null)
  error = $state<string | null>(null)
  lastOk = $state(0)
  needLogin = $state(false)
  private timer: ReturnType<typeof setTimeout> | null = null
  private fast = false

  start() {
    window.addEventListener('nw-auth-required', () => (this.needLogin = true))
    this.tick()
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) this.refresh()
    })
  }

  /** poll faster while a speed test runs */
  setFast(f: boolean) {
    this.fast = f
  }

  async refresh() {
    try {
      this.state = await get<State>('/api/state')
      this.error = null
      this.lastOk = Date.now()
      this.needLogin = false
    } catch (e: any) {
      if (e?.status === 401) this.needLogin = true
      else this.error = 'Network Warden is not responding. Is it still running?'
    }
  }

  private async tick() {
    if (!document.hidden) await this.refresh()
    const s = this.state
    const delay = this.fast || s?.speed.running ? 700 : 2500
    this.timer = setTimeout(() => this.tick(), delay)
  }
}

export const live = new Live()

// ---------- router (history API) ----------

class Router {
  path = $state(location.pathname.replace(/\/+$/, '') || '/')
  query = $state(new URLSearchParams(location.search))
  constructor() {
    window.addEventListener('popstate', () => {
      this.path = location.pathname.replace(/\/+$/, '') || '/'
      this.query = new URLSearchParams(location.search)
    })
  }
  go(to: string, replace = false) {
    const u = new URL(to, location.origin)
    if (replace) history.replaceState(null, '', u)
    else history.pushState(null, '', u)
    this.path = u.pathname.replace(/\/+$/, '') || '/'
    this.query = new URLSearchParams(u.search)
    window.scrollTo(0, 0)
  }
}

export const router = new Router()

// ---------- toasts ----------

export interface Toast { id: number; text: string; kind: 'ok' | 'error' | 'info' }

class Toasts {
  list = $state<Toast[]>([])
  private n = 0
  show(text: string, kind: Toast['kind'] = 'ok') {
    const id = ++this.n
    this.list.push({ id, text, kind })
    setTimeout(() => (this.list = this.list.filter((t) => t.id !== id)), kind === 'error' ? 7000 : 3500)
  }
  error(e: any) {
    this.show(e?.message || String(e), 'error')
  }
}

export const toasts = new Toasts()

// ---------- theme ----------

class Theme {
  mode = $state<'system' | 'light' | 'dark'>((localStorage.getItem('nw-theme') as any) || 'system')
  apply() {
    const dark = this.mode === 'dark' || (this.mode === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
    document.documentElement.dataset.theme = dark ? 'dark' : 'light'
  }
  set(m: 'system' | 'light' | 'dark') {
    this.mode = m
    localStorage.setItem('nw-theme', m)
    this.apply()
  }
}

export const theme = new Theme()
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => theme.apply())
