<script lang="ts">
  import { live, toasts } from '../lib/state.svelte'
  import { get, post } from '../lib/api'
  import { ago } from '../lib/format'
  import Toggle from '../components/Toggle.svelte'

  interface Conn { proto: string; localIp: string; localPort: number; remoteIp: string; remotePort: number; state: string; org?: string; cc?: string }
  interface AppConns { name: string; path: string; pids: number[]; conns: Conn[]; listening: number; system: boolean }
  interface Rule { name: string; action: string; path: string; created: number; expires?: number; strict?: boolean }
  interface KnownApp { path: string; name: string; firstSeen: number; lastSeen: number }
  interface FwStatus { helper: { installed: boolean; running: boolean; version?: string; error?: string; strict: boolean; pendingRevert?: number }; rules: Rule[] | null; elevated: boolean; helperVersion: string }

  const s = $derived(live.state!)
  let apps = $state<AppConns[]>([])
  let status = $state<FwStatus | null>(null)
  let known = $state<KnownApp[]>([])
  let cfg = $state<any>(null)
  let open = $state<Record<string, boolean>>({})
  let showSystem = $state(false)
  let filter = $state('')
  let busy = $state('')
  let now = $state(Date.now())

  async function load() {
    try {
      ;[apps, status] = await Promise.all([get<AppConns[]>('/api/connections'), get<FwStatus>('/api/firewall/status')])
    } catch (e) {
      toasts.error(e)
    }
  }
  async function loadCfg() {
    cfg = await get('/api/config')
    known = (await get<KnownApp[]>('/api/firewall/apps')) ?? []
  }
  load()
  loadCfg()
  $effect(() => {
    const t = setInterval(() => {
      now = Date.now()
      if (!document.hidden) load()
    }, status?.helper.pendingRevert ? 1000 : 5000)
    return () => clearInterval(t)
  })

  const helper = $derived(status?.helper)
  const ready = $derived(!!helper?.running && !helper?.error)
  const countdown = $derived(helper?.pendingRevert ? Math.max(0, Math.round((helper.pendingRevert - now) / 1000)) : 0)
  const shown = $derived(apps.filter((a) => (showSystem || !a.system) && (!filter || (a.name + a.path + a.conns.map((c) => c.org + c.remoteIp).join(' ')).toLowerCase().includes(filter.toLowerCase()))))

  async function act(label: string, path: string, body: any, okMsg: string) {
    busy = label
    try {
      await post(path, body)
      toasts.show(okMsg)
      await load()
    } catch (e) {
      toasts.error(e)
    } finally {
      busy = ''
    }
  }
  async function saveFw(patch: Record<string, any>) {
    try {
      Object.assign(cfg.firewall, patch)
      cfg = await post('/api/config', cfg)
      known = (await get<KnownApp[]>('/api/firewall/apps')) ?? []
    } catch (e) {
      toasts.error(e)
    }
  }
  function enable(on: boolean) {
    saveFw(on ? { enabled: true, learningUntil: cfg.firewall.learningUntil || Date.now() + 3 * 86400e3 } : { enabled: false })
  }
  async function install() {
    await act('install', '/api/helper/install', {}, 'Approve the Windows administrator prompt to finish installing')
    setTimeout(load, 4000)
    setTimeout(load, 10000)
  }
  async function uninstall() {
    if (!confirm('Remove the firewall helper? All rules Network Warden created are deleted and strict mode is turned off. Windows will ask for administrator approval.')) return
    await act('uninstall', '/api/helper/uninstall', {}, 'Approve the Windows administrator prompt to finish removing')
    setTimeout(load, 5000)
  }
  async function strict(on: boolean) {
    if (on && !confirm(`Strict mode blocks every app that isn't on the allowed list (${known.length} apps learned so far, plus Windows essentials).\n\nYou'll have 60 seconds to confirm the internet still works; otherwise everything is undone automatically.`)) return
    await act('strict', '/api/firewall/strict', { on }, on ? 'Strict mode on. Check that your internet works, then press Keep.' : 'Strict mode off')
  }
  function remaining(r: Rule) {
    return r.expires ? 'until ' + new Date(r.expires).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'permanent'
  }
</script>

<h1>Firewall</h1>
<p class="muted">See which apps on this PC use the internet and where they connect. With the helper installed you can close connections and block or allow apps using Windows Defender Firewall.</p>

{#if countdown > 0}
  <div class="banner warn section countdown">
    <div style="flex:1"><b>Strict mode is on. Does your internet still work?</b><br />If you don't press Keep, everything is undone in <b>{countdown} seconds</b>.</div>
    <button class="primary" onclick={() => act('confirm', '/api/firewall/confirm', {}, 'Strict mode kept')}>Keep changes</button>
    <button onclick={() => strict(false)}>Undo now</button>
  </div>
{/if}

<div class="grid two">
  <div class="card">
    <h2>Firewall helper</h2>
    {#if !helper}
      <p class="muted">Checking…</p>
    {:else if ready}
      <p><span class="pill ok">Installed and running</span> {#if helper.strict}<span class="pill warn">Strict mode</span>{/if}</p>
      {#if helper.version !== status?.helperVersion}
        <div class="banner warn" style="margin-bottom:8px"><div style="flex:1">This version of Network Warden comes with an updated helper. Windows will ask for administrator approval once.</div><button class="small primary" onclick={install} disabled={!!busy}>Update helper</button></div>
      {/if}
      <p class="muted">A small Windows service that makes firewall changes for you. It only accepts requests from your Windows account and logs every action.</p>
      <div class="row">
        <button class="small" onclick={() => act('restore', '/api/firewall/restore', {}, 'All Network Warden rules removed')} disabled={!!busy}>Remove all my rules</button>
        <button class="small danger" onclick={uninstall} disabled={!!busy}>Uninstall helper</button>
      </div>
    {:else}
      {#if helper.installed}<p><span class="pill warn">Installed but not running</span> <small class="muted">{helper.error}</small></p>{/if}
      <p>Blocking apps, closing connections, counting data per app and blocking ads need administrator rights. Network Warden itself never runs as administrator. Instead, a small helper service is installed once:</p>
      <ul>
        <li>Windows asks you to approve it (one time).</li>
        <li>It only takes orders from your account: firewall rules, data counts per app (Data usage page) and DNS blocking (Blocking page).</li>
        <li>It never changes anything by itself. Every rule it creates is listed here and can be removed.</li>
        <li>Uninstalling it removes every rule it made and puts your DNS setting back.</li>
      </ul>
      <button class="primary" onclick={install} disabled={!!busy}>{helper.installed ? 'Repair helper' : 'Install firewall helper'}</button>
    {/if}
  </div>

  <div class="card">
    <h2>Mode</h2>
    {#if cfg}
      <Toggle checked={cfg.firewall.enabled} onchange={enable} label="Learn which apps use the internet" hint="Keeps a list of programs that connect out. Needed for strict mode and new-app alerts. Nothing is blocked." />
      {#if cfg.firewall.enabled}
        <Toggle checked={cfg.firewall.askNewApps} onchange={(v) => saveFw({ askNewApps: v })} label="Tell me when a new app connects" hint="A notification the first time a program you haven't used before goes online." />
        {#if cfg.firewall.learningUntil > Date.now()}
          <p class="muted">Learning until {new Date(cfg.firewall.learningUntil).toLocaleDateString()}: use your PC normally so the list of everyday apps is complete. {known.length} apps so far.</p>
        {:else}
          <p class="muted">{known.length} apps known.</p>
        {/if}
        <hr />
        <b>Strict mode</b> <small class="muted">(advanced)</small>
        <p class="muted">Blocks every app that's not on the allowed list. Good for locked-down PCs; can break updates of apps you rarely use.</p>
        {#if helper?.strict}
          <button onclick={() => strict(false)} disabled={!ready || !!busy}>Turn strict mode off</button>
        {:else}
          <button onclick={() => strict(true)} disabled={!ready || !!busy || known.length < 3}>Turn on strict mode</button>
          {#if !ready}<small class="muted">Needs the helper.</small>{/if}
        {/if}
      {/if}
    {/if}
  </div>
</div>

{#if status?.rules?.length}
  <div class="card section">
    <h2>Rules created by Network Warden</h2>
    <table>
      <tbody>
        {#each status.rules.filter((r) => !r.strict) as r}
          <tr>
            <td><span class="pill {r.action === 'block' ? 'bad' : 'ok'}">{r.action}</span></td>
            <td>{r.path.split('\\').pop()}<br /><small class="muted mono">{r.path}</small></td>
            <td class="muted">{remaining(r)}</td>
            <td style="text-align:right"><button class="small" onclick={() => act('rm', '/api/firewall/remove', { rule: r.name }, 'Rule removed')}>Remove</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if status.rules.some((r) => r.strict)}<small class="muted">Plus {status.rules.filter((r) => r.strict).length} strict-mode allow rules.</small>{/if}
  </div>
{/if}

<div class="card section">
  <div class="row between">
    <h2>Apps connected right now ({shown.length})</h2>
    <div class="row">
      <input placeholder="Search app, company or IP" bind:value={filter} />
      <label class="row"><input type="checkbox" bind:checked={showSystem} /> Show Windows components</label>
    </div>
  </div>
  {#each shown as a (a.path + a.name)}
    <div class="app">
      <div class="row head">
        <button class="ghost expand" onclick={() => (open[a.path + a.name] = !open[a.path + a.name])} aria-expanded={!!open[a.path + a.name]}>
          {open[a.path + a.name] ? '▾' : '▸'} <b>{a.name.replace(/\.exe$/i, '')}</b>
          <span class="pill muted">{a.conns.length} connection{a.conns.length === 1 ? '' : 's'}</span>
          <small class="muted">{[...new Set(a.conns.map((c) => c.org).filter(Boolean))].slice(0, 3).join(', ')}</small>
        </button>
        <span class="spacer"></span>
        {#if a.path && ready}
          <button class="small" onclick={() => act('b' + a.path, '/api/firewall/block', { path: a.path, minutes: 60 }, a.name + ' blocked for 1 hour')} disabled={!!busy}>Block 1 h</button>
          <button class="small danger" onclick={() => confirm('Block ' + a.name + ' from the internet until you remove the rule?') && act('b' + a.path, '/api/firewall/block', { path: a.path, minutes: 0 }, a.name + ' blocked')} disabled={!!busy}>Block</button>
        {/if}
      </div>
      {#if open[a.path + a.name]}
        <div class="table-wrap">
          <small class="muted mono">{a.path || 'path unavailable (protected process)'}</small>
          <table>
            <thead><tr><th>Remote</th><th>Company / network</th><th>State</th><th></th></tr></thead>
            <tbody>
              {#each a.conns as c}
                <tr>
                  <td class="mono">{c.remoteIp}:{c.remotePort} <small class="muted">{c.proto}</small></td>
                  <td>{c.org || '…'} {#if c.cc}<small class="muted">{c.cc}</small>{/if}</td>
                  <td class="muted">{c.state.replace('-', ' ')}</td>
                  <td style="text-align:right">{#if ready && c.proto === 'tcp' && c.state === 'established'}{#if c.remoteIp.includes(':')}<small class="muted" title="Windows can only close IPv4 connections directly. Block the app instead.">IPv6</small>{:else}<button class="small ghost" onclick={() => act('c', '/api/firewall/close', c, 'Connection closed')}>Close</button>{/if}{/if}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {:else}
    <p class="muted">No connections match.</p>
  {/each}
</div>

{#if known.length}
  <details class="card section">
    <summary><b>Apps that have used the internet ({known.length})</b></summary>
    <table>
      <tbody>
        {#each known as k}
          <tr><td>{k.path.split('\\').pop()}<br /><small class="muted mono">{k.path}</small></td><td class="muted">first {ago(k.firstSeen, s.now)} · last {ago(k.lastSeen, s.now)}</td></tr>
        {/each}
      </tbody>
    </table>
  </details>
{/if}

<style>
  ul { padding-left: 18px; }
  .app { border-bottom: 1px solid var(--line); padding: 4px 0; }
  .app:last-child { border-bottom: 0; }
  .expand { gap: 8px; padding: 6px 4px; white-space: normal; text-align: left; }
  .countdown { position: sticky; top: 8px; z-index: 20; }
</style>
