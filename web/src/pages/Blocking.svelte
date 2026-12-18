<script lang="ts">
  // DNS blocking on this PC: ads, trackers, dangerous sites and optional
  // categories, done by the helper so it keeps working while this window is closed.
  import { get, post, type BlockingView, type DNSBlockCfg } from '../lib/api'
  import { toasts, router } from '../lib/state.svelte'
  import { ago, time } from '../lib/format'

  let view = $state<BlockingView | null>(null)
  let days = $state(1)
  let busy = $state('')
  let cfg = $state<DNSBlockCfg | null>(null)
  let dirty = $state(false)
  let allowText = $state('')
  let blockText = $state('')
  let checkName = $state('')
  let checkResult = $state<{ name: string; blocked: boolean; list: string } | null>(null)
  let openApp = $state<string | null>(null)
  let now = $state(Date.now())

  async function load() {
    try {
      view = await get<BlockingView>('/api/dnsblock?days=' + days)
      if (!dirty) {
        cfg = $state.snapshot(view.config)
        allowText = view.config.allow.join('\n')
        blockText = view.config.block.join('\n')
      }
    } catch (e) {
      toasts.error(e)
    }
  }
  // refresh faster while lists download; only this flag (not every reload) restarts the timer
  const downloading = $derived(!!view?.status?.loading)
  $effect(() => {
    days
    load()
  })
  $effect(() => {
    const t = setInterval(() => { now = Date.now(); load() }, downloading ? 3000 : 15000)
    return () => clearInterval(t)
  })

  async function act(name: string, path: string, body: object, ok?: string) {
    busy = name
    try {
      const v = await post<BlockingView>(path, body)
      if (v && 'config' in v) view = v
      if (ok) toasts.show(ok)
      await load()
    } catch (e) {
      toasts.error(e)
    } finally {
      busy = ''
    }
  }
  const turnOn = () => act('on', '/api/dnsblock/on', {}, 'DNS blocking is on')
  function turnOff() {
    act('off', '/api/dnsblock/off', {}, 'DNS blocking is off; your previous DNS settings are back')
  }
  const pause = (m: number) => act('pause', '/api/dnsblock/pause', { minutes: m }, m ? `Paused for ${m >= 60 ? m / 60 + ' hour' + (m > 60 ? 's' : '') : m + ' minutes'}` : 'Blocking again')
  async function save() {
    if (!cfg) return
    const lines = (t: string) => t.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean)
    const c = { ...cfg, allow: lines(allowText), block: lines(blockText) }
    busy = 'save'
    try {
      view = await post<BlockingView>('/api/dnsblock/settings', c)
      dirty = false
      toasts.show(view.status?.enabled ? 'Saved. Lists are updated in the background.' : 'Saved')
      await load()
    } catch (e) {
      toasts.error(e)
    } finally {
      busy = ''
    }
  }
  async function allow(name: string) {
    if (!confirm(`Always allow ${name}? It's added to your allow list.`)) return
    await act('allow', '/api/dnsblock/allow', { name }, `${name} is allowed. Apps may need a minute (or a restart) to notice.`)
    dirty = false
  }
  async function check() {
    if (!checkName.trim()) return
    try {
      checkResult = await post('/api/dnsblock/check', { name: checkName })
    } catch (e) {
      toasts.error(e)
    }
  }
  function toggleList(id: string, on: boolean) {
    if (!cfg) return
    cfg.lists = on ? [...cfg.lists, id] : cfg.lists.filter((x) => x !== id)
    dirty = true
  }

  function listNote(ls: { rules: number; updated?: number; error?: string }) {
    if (ls.error === 'not downloaded yet') return st?.enabled ? 'Downloading…' : 'Downloaded when blocking is on'
    const sites = ls.rules.toLocaleString() + ' sites' + (ls.updated ? ' · updated ' + ago(ls.updated) : '')
    if (!ls.error) return sites
    return ls.rules ? `${sites} · couldn't update (${ls.error}), using this copy` : `Couldn't download (${ls.error}); trying again later`
  }
  const st = $derived(view?.status)
  const paused = $derived(!!st?.pausedUntil && st.pausedUntil > now)
  const listStatus = (id: string) => st?.lists.find((l) => l.id === id)
  const pct = $derived(view && view.queries ? Math.round((view.blocked / view.queries) * 1000) / 10 : 0)
  const maxDay = $derived(Math.max(1, ...(view?.days ?? []).map((d) => d[1])))
  const groups: { id: 'ads' | 'security' | 'content'; title: string }[] = [
    { id: 'ads', title: 'Ads & tracking' },
    { id: 'security', title: 'Safety' },
    { id: 'content', title: 'Categories (for parents, focus or work)' },
  ]
</script>

<h1>Blocking</h1>
<p class="muted">Block ads, trackers and dangerous sites for every app and browser on this PC. Every lookup is checked on this PC; nothing about the sites you visit is sent anywhere.</p>

{#if !view || !cfg}
  <div class="card empty">Loading…</div>
{:else}
  {#if !view.available}
    <div class="banner warn">
      <div style="flex:1">
        {#if view.reason === 'helper-old'}
          Blocking needs the updated helper that comes with this version. Windows will ask for administrator approval once.
        {:else if view.reason === 'helper-stopped'}
          The helper service is installed but not running.
        {:else}
          Blocking needs the small helper service, because changing this PC's DNS setting needs administrator rights. Network Warden itself never runs as administrator.
        {/if}
      </div>
      <button class="small primary" onclick={() => router.go('/firewall')}>{view.reason === 'needs-helper' ? 'Install helper' : 'Open helper settings'}</button>
    </div>
  {/if}

  <div class="card section">
    <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
      <div>
        <h2 style="margin:0">
          {#if !st?.enabled}Blocking is off
          {:else if paused}Paused until {time(st.pausedUntil!)}
          {:else if st.running}Blocking is on
          {:else}Blocking is on, but not working right now{/if}
        </h2>
        {#if st?.enabled && st.running}
          <small class="muted">{st.rules.toLocaleString()} sites on {st.lists.filter((l) => l.rules > 0).length} lists{st.loading ? ' · downloading lists…' : ''}{st.adapters.length ? ' · ' + st.adapters.join(', ') : ''}</small>
        {/if}
      </div>
      <div class="row" style="gap:6px;flex-wrap:wrap">
        {#if st?.enabled}
          {#if paused}
            <button class="small primary" onclick={() => pause(0)} disabled={!!busy}>Resume now</button>
          {:else}
            <button class="small" onclick={() => pause(10)} disabled={!!busy}>Pause 10 min</button>
            <button class="small" onclick={() => pause(60)} disabled={!!busy}>Pause 1 hour</button>
          {/if}
          <button class="small danger" onclick={turnOff} disabled={!!busy}>{busy === 'off' ? 'Turning off…' : 'Turn off'}</button>
        {:else}
          <button class="primary" onclick={turnOn} disabled={!!busy || !view.available}>{busy === 'on' ? 'Turning on…' : 'Turn on blocking'}</button>
        {/if}
      </div>
    </div>
    {#if st?.error}<div class="banner bad" style="margin-top:10px">{st.error}</div>{/if}
    {#if st?.conflict}
      <p class="muted" style="margin-top:8px">ⓘ {st.conflict} is also running on this PC. {st.enabled ? `Both filters apply: apps ask Network Warden, and allowed lookups then pass through ${st.conflict}.` : `If ${st.conflict} filters DNS too, you can keep using it instead, or use both.`}</p>
    {/if}
    {#if st?.fallback}<p class="muted">ⓘ Your network doesn't give this PC a DNS server, so allowed lookups go to Cloudflare (1.1.1.1) and Google (8.8.8.8).</p>{/if}
    {#if !st?.enabled}
      <details class="muted" style="margin-top:8px">
        <summary>How it works, and how to undo it</summary>
        <ul>
          <li>The helper runs a small DNS server on this PC and points Windows' DNS setting at it. Lookups for blocked sites get "nothing here"; everything else goes to the DNS server you used before (usually your router), so local names and your ISP's caches keep working.</li>
          <li>Turning it off, pausing it, removing the helper or the helper stopping for any reason puts your previous DNS setting back.</li>
          <li>It covers this PC only. To protect every device at home, blocking has to run on your router or a small always-on computer.</li>
          <li>Browsers with "secure DNS" set to a specific provider (Firefox in some countries, or one you chose yourself) skip it. Set them to use the system's DNS.</li>
        </ul>
      </details>
    {/if}
  </div>

  {#if st?.enabled || view.queries > 0}
    <div class="card section">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
        <h2>What was blocked</h2>
        <div class="seg" role="group" aria-label="Period">
          {#each [[1, 'Today'], [7, '7 days'], [30, '30 days']] as [d, l]}
            <button class:active={days === d} onclick={() => (days = d as number)}>{l}</button>
          {/each}
        </div>
      </div>
      <div class="grid four">
        <div class="kpi"><span class="label">Lookups</span><span class="big">{view.queries.toLocaleString()}</span></div>
        <div class="kpi"><span class="label">Blocked</span><span class="big">{view.blocked.toLocaleString()}</span><small class="muted">{pct}% of lookups</small></div>
      </div>
      {#if days > 1 && view.days.length > 1}
        <small class="muted"><i class="sw b"></i> blocked <i class="sw a"></i> allowed</small>
        <div class="days" aria-label="Lookups per day">
          {#each view.days as d}
            <div class="day" title="{new Date(d[0]).toLocaleDateString()}: {d[2]} of {d[1]} blocked">
              <div class="col" style="height:{Math.max(2, (d[1] / maxDay) * 100)}%"><span class="b" style="flex:{d[2]}"></span><span class="a" style="flex:{d[1] - d[2]}"></span></div>
              <small>{new Date(d[0]).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</small>
            </div>
          {/each}
        </div>
      {/if}

      {#if view.apps.length}
        <h3>Apps that tried to reach blocked sites</h3>
        <table class="list">
          <thead><tr><th>App</th><th class="num">Blocked</th></tr></thead>
          <tbody>
            {#each view.apps as a (a.app)}
              <tr class="click" tabindex="0" aria-expanded={openApp === a.app} onclick={() => (openApp = openApp === a.app ? null : a.app)} onkeydown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), (openApp = openApp === a.app ? null : a.app))}>
                <td><b>{a.name}</b><br /><small class="muted path">{a.app}</small></td>
                <td class="num">{a.n.toLocaleString()}</td>
              </tr>
              {#if openApp === a.app}
                <tr><td colspan="2">
                  {#each a.names as n}
                    <div class="row name"><code>{n.name}</code><small class="muted">{n.n}× · {n.list}</small><button class="small" onclick={() => allow(n.name)}>Allow</button></div>
                  {/each}
                </td></tr>
              {/if}
            {/each}
          </tbody>
        </table>
      {:else if st?.enabled && !st.watching}
        <p class="muted">Which app asked can't be shown on this PC (Windows' DNS events aren't available).</p>
      {/if}

      {#if view.top.length}
        <h3>Most blocked sites</h3>
        <div class="names">
          {#each view.top.slice(0, 30) as n}
            <div class="row name"><code>{n.name}</code><small class="muted">{n.n.toLocaleString()}× · {n.list}</small><button class="small" onclick={() => allow(n.name)}>Allow</button></div>
          {/each}
        </div>
      {:else}
        <p class="muted">Nothing blocked in this period yet.</p>
      {/if}
    </div>
  {/if}

  <div class="card section">
    <h2>Is a site blocked?</h2>
    <p class="muted">If a site or app stopped working, check whether it's blocked and by which list.</p>
    <form class="row" style="gap:8px" onsubmit={(ev) => { ev.preventDefault(); check() }}>
      <input type="text" bind:value={checkName} placeholder="e.g. ads.example.com" aria-label="Website name" style="max-width:320px" />
      <button class="small" disabled={!view.available}>Check</button>
    </form>
    {#if checkResult}
      <p>
        {#if checkResult.blocked}
          <span class="pill bad">Blocked</span> <b>{checkResult.name}</b> is on <b>{checkResult.list}</b>. <button class="small" onclick={() => allow(checkResult!.name)}>Allow it</button>
        {:else}
          <span class="pill ok">Not blocked</span> <b>{checkResult.name}</b>{st?.enabled ? '' : ' (blocking is off, and only lists downloaded while it was on are checked)'}
        {/if}
      </p>
    {/if}
  </div>

  <div class="card section">
    <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
      <h2>Block lists</h2>
      {#if st?.enabled}<button class="small" onclick={() => act('update', '/api/dnsblock/update', {}, 'Downloading the latest lists…')} disabled={!!busy}>Update lists now</button>{/if}
    </div>
    <p class="muted">Lists are downloaded by the helper once a day while blocking is on. Pick a few; more isn't always better.</p>
    {#each groups as g}
      <h3>{g.title}</h3>
      {#each view.catalogue.filter((l) => l.category === g.id) as l}
        {@const ls = listStatus(l.id)}
        <label class="listrow">
          <input type="checkbox" checked={cfg.lists.includes(l.id)} onchange={(ev) => toggleList(l.id, (ev.target as HTMLInputElement).checked)} />
          <span>
            <b>{l.name}</b> <small class="muted">{l.source} · {l.size}</small><br />
            <small class="muted">{l.desc}</small>
            {#if ls && cfg.lists.includes(l.id)}<br /><small class={ls.error && !ls.rules ? 'warn-text' : 'muted'}>{listNote(ls)}</small>{/if}
          </span>
        </label>
      {/each}
    {/each}
    <h3>Your own lists</h3>
    {#each cfg.custom as c, i}
      <div class="row" style="gap:6px;margin-bottom:6px;flex-wrap:wrap">
        <input type="checkbox" bind:checked={c.on} onchange={() => (dirty = true)} aria-label="Use this list" />
        <input type="text" bind:value={c.name} oninput={() => (dirty = true)} placeholder="Name" style="max-width:160px" aria-label="List name" />
        <input type="url" bind:value={c.url} oninput={() => (dirty = true)} placeholder="https://…" style="flex:1;min-width:220px" aria-label="List address" />
        <button class="small" onclick={() => { cfg!.custom.splice(i, 1); dirty = true }} aria-label="Remove list">✕</button>
      </div>
    {/each}
    <button class="small" onclick={() => { cfg!.custom.push({ name: '', url: '', on: true }); dirty = true }} disabled={cfg.custom.length >= 10}>+ Add a list by address</button>
    <small class="muted">Hosts files, adblock-style lists (||example.com^) and one-name-per-line lists work.</small>

    <div class="grid two" style="margin-top:14px">
      <label>
        <b>Always allow</b> <small class="muted">one per line; includes subdomains</small>
        <textarea rows="5" bind:value={allowText} oninput={() => (dirty = true)} placeholder="example.com"></textarea>
      </label>
      <label>
        <b>Always block</b> <small class="muted">one per line; includes subdomains</small>
        <textarea rows="5" bind:value={blockText} oninput={() => (dirty = true)} placeholder="distracting-site.example"></textarea>
      </label>
    </div>
    <div class="row" style="gap:8px;margin-top:10px">
      <button class="primary" onclick={save} disabled={!dirty || !!busy}>{busy === 'save' ? 'Saving…' : 'Save lists'}</button>
      {#if dirty}<button class="small" onclick={() => { dirty = false; load() }}>Undo changes</button>{/if}
    </div>
  </div>
{/if}

<style>
  .seg { display: inline-flex; border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden }
  .seg button { border: 0; border-radius: 0; background: transparent; padding: 4px 12px }
  .seg button.active { background: var(--accent-soft); color: var(--accent); font-weight: 600 }
  .days { display: flex; gap: 4px; height: 120px; margin: 12px 0 }
  .day { flex: 1; display: flex; flex-direction: column; justify-content: flex-end; align-items: center; min-width: 0 }
  .col { width: 100%; max-width: 40px; display: flex; flex-direction: column-reverse; border-radius: 3px 3px 0 0; overflow: hidden }
  .col .a, .sw.a { background: var(--info); min-height: 1px }
  .col .b, .sw.b { background: var(--bad) }
  .sw { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin: 0 3px 0 8px; vertical-align: middle }
  .day small { font-size: 10px; color: var(--muted); white-space: nowrap }
  .list { width: 100% }
  .num { text-align: right }
  .path { word-break: break-all }
  tr.click { cursor: pointer }
  tr.click:hover { background: var(--panel-2) }
  .name { gap: 10px; padding: 3px 0; align-items: center }
  .name code { flex: 1; word-break: break-all }
  .listrow { display: flex; gap: 10px; align-items: flex-start; padding: 6px 0; cursor: pointer }
  .listrow input { margin-top: 4px }
  textarea { width: 100%; font-family: var(--mono); margin-top: 4px }
  h3 { margin: 14px 0 4px; font-size: 14px }
</style>
