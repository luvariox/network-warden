<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { get, post } from '../lib/api'
  import { mb } from '../lib/format'

  const s = $derived(live.state!)
  let about = $state<{ version: string; dataDir: string; services: { name: string; why: string; sees: string }[] } | null>(null)
  get('/api/about').then((a) => (about = a)).catch((e) => toasts.error(e))

  type Progress = { state: 'idle' | 'downloading' | 'verifying' | 'restarting' | 'error'; version?: string; done: number; total: number; error?: string }
  let prog = $state<Progress>({ state: 'idle', done: 0, total: 0 })
  let waiting = $state(false) // waiting for the new version to answer
  get('/api/update/progress').then((p) => (prog = p)).catch(() => {})
  const busy = $derived(prog.state === 'downloading' || prog.state === 'verifying' || prog.state === 'restarting' || waiting)
  const pct = $derived(prog.total > 0 ? Math.min(100, Math.round((prog.done / prog.total) * 100)) : 0)

  async function checkUpdate() {
    try {
      const u = await post('/api/update/check')
      toasts.show(u?.available ? `Version ${u.latest} is available` : 'You have the latest version', 'info')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }

  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

  async function install() {
    try {
      prog = await post('/api/update/install')
    } catch (e) {
      toasts.error(e)
      return
    }
    // follow the download, then wait for the new version to come up
    while (prog.state === 'downloading' || prog.state === 'verifying') {
      await sleep(700)
      try {
        prog = await get('/api/update/progress')
      } catch {
        break
      }
    }
    if (prog.state === 'error') return
    waiting = true
    const from = about?.version ?? s.version
    const until = Date.now() + 120_000
    await sleep(3000)
    while (Date.now() < until) {
      try {
        const a = await get('/api/about')
        if (a.version !== from) break
        const p: Progress = await get('/api/update/progress')
        if (p.state === 'error') {
          prog = p // the new version didn't start and this one was put back
          waiting = false
          return
        }
      } catch {
        // the app is restarting
      }
      await sleep(1500)
    }
    location.reload()
  }
</script>

<h1>About & privacy</h1>

<div class="grid two">
  <div class="card">
    <h2>Network Warden {s.version}</h2>
    <p>Free and open source (MIT licence). Windows 10 22H2 or newer.</p>
    <table>
      <tbody>
        <tr><th>Data folder</th><td class="mono">{about?.dataDir ?? '…'}</td></tr>
        <tr><th>Database</th><td>{s.dbMB} MB {#if s.droppedWrites}<span class="pill warn">{s.droppedWrites} writes dropped</span>{/if}</td></tr>
        <tr><th>Memory</th><td>{s.memMB} MB</td></tr>
        <tr><th>Data used by monitoring</th><td>{mb(s.usage.todayMB)} today · {mb(s.usage.monthMB)} this month</td></tr>
      </tbody>
    </table>
    {#if s.update?.available || prog.state !== 'idle'}
      <div class="update section">
        {#if waiting || prog.state === 'restarting'}
          <p><b>Restarting into version {prog.version}…</b> This page reloads by itself when it's ready. If the new version doesn't start, the current one is put back.</p>
        {:else if prog.state === 'downloading' || prog.state === 'verifying'}
          <p>
            <b>{prog.state === 'verifying' ? 'Checking the download…' : `Downloading version ${prog.version}…`}</b>
            {prog.total ? `${(prog.done / 1048576).toFixed(1)} of ${(prog.total / 1048576).toFixed(1)} MB` : ''}
          </p>
          <div class="bar"><div style="width:{pct}%"></div></div>
        {:else}
          {#if prog.state === 'error'}<p class="err">{prog.error}</p>{/if}
          {#if s.update?.available}
            <p><b>Version {s.update.latest} is available.</b> Network Warden downloads it from its GitHub release, checks it against the release's checksum, and restarts. Your settings and history stay. If the new version doesn't start, this one is put back.</p>
            <div class="row">
              <button class="primary" onclick={install} disabled={busy}>Download and install</button>
              <a class="btn" href={s.update.url} target="_blank" rel="noopener">See what's new</a>
            </div>
          {/if}
        {/if}
      </div>
    {/if}
    <div class="row" style="margin-top:12px">
      <button onclick={checkUpdate} disabled={busy}>Check for updates</button>
      <a class="btn" href="https://github.com/luvariox/network-warden" target="_blank" rel="noopener">Project page</a>
      <a class="btn" href="/feedback" onclick={(e) => { e.preventDefault(); router.go('/feedback') }}>Report a problem or send feedback</a>
    </div>
  </div>
  <div class="card">
    <h2>Your privacy</h2>
    <ul>
      <li>All measurements, events, notes and device lists are stored <b>only on this PC</b>.</li>
      <li>No account, no analytics, no telemetry. The only automatic contact with the developer's side is an optional daily version check on GitHub.</li>
      <li>Secrets (alert tokens, router passwords) are encrypted with your Windows account.</li>
      <li>Network Warden never intercepts other devices' traffic. Device lists come from your PC's own network table and, if you allow it, your router.</li>
      <li>It does not read your Windows location. Location access is only needed because Windows treats Wi-Fi names as location data.</li>
    </ul>
  </div>
</div>

<div class="card section">
  <h2>Services Network Warden contacts</h2>
  <p class="muted">To measure your connection it has to talk to servers on the internet. Each of these sees your public IP address, like any website you visit.</p>
  <table>
    <thead><tr><th>Service</th><th>Why</th><th>What they see</th></tr></thead>
    <tbody>
      {#each about?.services ?? [] as sv}
        <tr><td><b>{sv.name}</b></td><td>{sv.why}</td><td class="muted">{sv.sees}</td></tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  th { width: 170px; }
  .update { border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
  .update p { margin: 0 0 8px; }
  .err { color: var(--bad); }
  .bar { height: 8px; border-radius: 4px; background: var(--line); overflow: hidden; }
  .bar > div { height: 100%; background: var(--accent); transition: width 0.3s; }
  ul { padding-left: 18px; margin: 0; }
  li { margin: 4px 0; }
</style>
