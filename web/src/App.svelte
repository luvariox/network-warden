<script lang="ts">
  import { live, router, toasts, theme } from './lib/state.svelte'
  import { post } from './lib/api'
  import Overview from './pages/Overview.svelte'
  import Apps from './pages/Apps.svelte'
  import Servers from './pages/Servers.svelte'
  import History from './pages/History.svelte'
  import Events from './pages/Events.svelte'
  import Speed from './pages/Speed.svelte'
  import Reports from './pages/Reports.svelte'
  import Network from './pages/Network.svelte'
  import WiFi from './pages/WiFi.svelte'
  import Usage from './pages/Usage.svelte'
  import Blocking from './pages/Blocking.svelte'
  import Firewall from './pages/Firewall.svelte'
  import Settings from './pages/Settings.svelte'
  import Setup from './pages/Setup.svelte'
  import About from './pages/About.svelte'
  import Feedback from './pages/Feedback.svelte'
  import WhatsNew from './pages/WhatsNew.svelte'
  import Login from './pages/Login.svelte'
  import { levelClass, levelLabel } from './lib/format'
  import SearchBox from './components/SearchBox.svelte'

  const nav = [
    { path: '/', label: 'Overview', icon: '◉' },
    { path: '/apps', label: 'Apps', icon: '▣' },
    { path: '/servers', label: 'Servers', icon: '≡' },
    { path: '/history', label: 'History', icon: '◔' },
    { path: '/events', label: 'Timeline', icon: '☰' },
    { path: '/speed', label: 'Speed test', icon: '⚡' },
    { path: '/reports', label: 'Reports', icon: '⎙' },
    { path: '/network', label: 'Network', icon: '⌂' },
    { path: '/wifi', label: 'Wi-Fi', icon: '≋' },
    { path: '/usage', label: 'Data usage', icon: '◔' },
    { path: '/blocking', label: 'Blocking', icon: '⊘' },
    { path: '/firewall', label: 'Firewall', icon: '⛨' },
    { path: '/settings', label: 'Settings', icon: '⚙' },
    { path: '/feedback', label: 'Send feedback', icon: '✉' },
    { path: '/about', label: 'About & privacy', icon: 'ⓘ' },
  ]

  const s = $derived(live.state)
  const showSetup = $derived(router.path === '/setup' || (s !== null && !s.setupDone && router.path === '/'))

  function link(e: MouseEvent, path: string) {
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return
    e.preventDefault()
    router.go(path)
  }

  // one-time "updated" banner
  let hideNew = $state(false)
  async function seenNew() {
    hideNew = true
    try {
      await post('/api/whatsnew/seen', {})
    } catch {}
  }
  $effect(() => {
    if (router.path === '/whats-new' && s?.whatsNew) seenNew()
  })

  async function togglePause() {
    try {
      await post('/api/pause', { paused: !s?.paused })
      await live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }

  // app-wide search: Ctrl+K, or "/" when not typing in a field
  let searching = $state(false)
  function globalKey(e: KeyboardEvent) {
    const typing = (e.target as HTMLElement)?.closest?.('input, textarea, select, [contenteditable]')
    if ((e.key === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !typing)) {
      e.preventDefault()
      searching = true
    }
  }

  $effect(() => {
    const lvl = s?.diag.level
    document.title = s ? (lvl && lvl !== 'ok' ? `(${levelLabel(lvl)}) ` : '') + 'Network Warden' : 'Network Warden'
  })
</script>

<svelte:window onkeydown={globalKey} />

{#if live.needLogin}
  <Login />
{:else if showSetup}
  <Setup />
{:else}
  <div class="layout">
    <aside>
      <a class="brand" href="/" onclick={(e) => link(e, '/')}>
        <img src="/favicon.svg" alt="" width="26" height="26" />
        <span>Network Warden</span>
      </a>
      <button class="search-btn" onclick={() => (searching = true)} aria-label="Search (Ctrl+K)">
        <span aria-hidden="true">⌕</span> Search <kbd>Ctrl K</kbd>
      </button>
      <nav>
        {#each nav as n}
          <a href={n.path} class:active={router.path === n.path} onclick={(e) => link(e, n.path)}>
            <span class="icon" aria-hidden="true">{n.icon}</span>{n.label}
          </a>
        {/each}
      </nav>
      <div class="foot">
        {#if s}
          <div class="row status">
            <span class="dot {levelClass(s.paused ? 'off' : s.diag.level)}"></span>
            <span>{s.paused ? 'Paused' : levelLabel(s.diag.level)}</span>
            <span class="spacer"></span>
            <button class="small" onclick={togglePause}>{s.paused ? 'Resume' : 'Pause'}</button>
          </div>
          <small class="muted">v{s.version} · <a href="/whats-new" onclick={(e) => link(e, '/whats-new')}>What's new</a></small>
        {/if}
        <select aria-label="Theme" value={theme.mode} onchange={(e) => theme.set((e.target as HTMLSelectElement).value as any)}>
          <option value="system">Theme: system</option>
          <option value="light">Theme: light</option>
          <option value="dark">Theme: dark</option>
        </select>
      </div>
    </aside>
    <main>
      {#if s?.whatsNew && !hideNew && router.path !== '/whats-new'}
        <div class="banner info whatsnew" role="status">
          <span>Network Warden was updated to <b>{s.whatsNew}</b>.</span>
          <a class="btn small" href="/whats-new" onclick={(e) => { seenNew(); link(e, '/whats-new') }}>See what's new</a>
          <button class="small ghost" onclick={seenNew}>Dismiss</button>
        </div>
      {/if}
      {#if live.error}
        <div class="banner bad" style="margin-bottom:16px">{live.error}</div>
      {/if}
      {#if !s}
        <div class="empty">Loading…</div>
      {:else if router.path === '/'}
        <Overview />
      {:else if router.path === '/apps'}
        <Apps />
      {:else if router.path === '/servers'}
        <Servers />
      {:else if router.path === '/history'}
        <History />
      {:else if router.path === '/events'}
        <Events />
      {:else if router.path === '/speed'}
        <Speed />
      {:else if router.path === '/reports'}
        <Reports />
      {:else if router.path === '/network'}
        <Network />
      {:else if router.path === '/wifi'}
        <WiFi />
      {:else if router.path === '/usage'}
        <Usage />
      {:else if router.path === '/blocking'}
        <Blocking />
      {:else if router.path === '/firewall'}
        <Firewall />
      {:else if router.path === '/settings'}
        <Settings />
      {:else if router.path === '/whats-new'}
        <WhatsNew />
      {:else if router.path === '/feedback'}
        <Feedback />
      {:else if router.path === '/about'}
        <About />
      {:else}
        <div class="empty">Page not found. <a href="/" onclick={(e) => link(e, '/')}>Go to Overview</a></div>
      {/if}
    </main>
  </div>
{/if}

{#if searching}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="palette-bg" onclick={(e) => e.target === e.currentTarget && (searching = false)}>
    <div class="palette" role="dialog" aria-modal="true" aria-label="Search">
      <SearchBox autofocus onclose={() => (searching = false)} />
      <small class="muted">↑ ↓ to choose · Enter to open · Esc to close</small>
    </div>
  </div>
{/if}

<div class="toasts" aria-live="polite">
  {#each toasts.list as t (t.id)}
    <div class="toast {t.kind}">{t.text}</div>
  {/each}
</div>

<style>
  .layout { display: grid; grid-template-columns: 220px minmax(0, 1fr); min-height: 100vh; }
  aside { background: var(--panel); border-right: 1px solid var(--line); padding: 16px 12px; display: flex; flex-direction: column; gap: 14px; position: sticky; top: 0; height: 100vh; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; color: var(--text); padding: 4px 6px; }
  .brand:hover { text-decoration: none; }
  nav { display: flex; flex-direction: column; gap: 2px; overflow-y: auto; }
  nav a { color: var(--text); padding: 8px 10px; border-radius: 8px; display: flex; gap: 10px; align-items: center; }
  nav a:hover { background: var(--panel-2); text-decoration: none; }
  nav a.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
  .search-btn { display: flex; align-items: center; gap: 8px; width: 100%; text-align: left; color: var(--muted); background: var(--panel-2); border: 1px solid var(--line); border-radius: 8px; padding: 7px 10px; cursor: pointer; font: inherit; }
  .search-btn:hover { color: var(--text); }
  .search-btn kbd { margin-left: auto; font-size: 11px; opacity: 0.8; }
  .palette-bg { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.35); z-index: 90; display: flex; justify-content: center; align-items: flex-start; padding-top: 12vh; }
  .palette { width: min(560px, 92vw); display: flex; flex-direction: column; gap: 6px; }
  .palette small { color: #fff; opacity: 0.85; text-align: center; }
  .whatsnew { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 16px; }
  .whatsnew span { flex: 1; }
  .icon { width: 18px; text-align: center; opacity: 0.8; }
  .foot { margin-top: auto; display: flex; flex-direction: column; gap: 8px; }
  .status { font-size: 13px; }
  main { padding: 24px 28px 60px; max-width: 1400px; width: 100%; }
  .toasts { position: fixed; bottom: 18px; right: 18px; display: flex; flex-direction: column; gap: 8px; z-index: 100; }
  .toast { background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--ok); padding: 10px 14px; border-radius: 8px; box-shadow: var(--shadow); max-width: 420px; }
  .toast.error { border-left-color: var(--bad); }
  .toast.info { border-left-color: var(--info); }
  @media (max-width: 860px) {
    .layout { grid-template-columns: 1fr; }
    aside { position: static; height: auto; }
    nav { flex-direction: row; flex-wrap: wrap; }
    main { padding: 16px; }
  }
</style>
