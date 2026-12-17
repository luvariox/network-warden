<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { post } from '../lib/api'
  import { ago, levelClass, levelLabel } from '../lib/format'

  const s = $derived(live.state!)
  const apps = $derived(
    [...(s.apps ?? [])].sort((a, b) => rank(b.status) - rank(a.status) || a.name.localeCompare(b.name)),
  )
  let running = $state(false)

  function rank(st: string) {
    return ({ blocked: 4, fail: 3, outage: 2, slow: 1 } as Record<string, number>)[st] ?? 0
  }

  async function runNow() {
    running = true
    try {
      await post('/api/run', { check: 'apps' })
      toasts.show('Checking all apps now. Results appear in about 20 seconds.', 'info')
      setTimeout(() => {
        live.refresh()
        running = false
      }, 20000)
    } catch (e) {
      running = false
      toasts.error(e)
    }
  }
</script>

<div class="row between">
  <div>
    <h1>Apps</h1>
    <p class="muted">Each app is checked the way the app itself connects: messages, media, voice and calls separately. Partial problems (for example only Discord voice, or only WhatsApp photos) show up here.</p>
  </div>
  <div class="row">
    <button onclick={runNow} disabled={running}>{running ? 'Checking…' : 'Check all now'}</button>
    <a class="btn" href="/settings?tab=apps" onclick={(e) => { e.preventDefault(); router.go('/settings?tab=apps') }}>Choose apps</a>
  </div>
</div>

<div class="legend row muted">
  <span class="pill ok">Works</span>
  <span class="pill warn">Slow</span>
  <span class="pill bad">Not working</span>
  <span class="pill bad">Blocked</span><small>= looks deliberately filtered (DNS tampering, connection resets)</small>
  <span class="pill warn">Service outage</span><small>= the app's own status page reports a problem</small>
</div>

{#if !apps.length}
  <div class="card empty">Checking your apps… the first results appear within a minute of starting. You can choose which apps to check under <a href="/settings?tab=apps" onclick={(e) => { e.preventDefault(); router.go('/settings?tab=apps') }}>Settings → Apps</a>.</div>
{/if}

<div class="grid two">
  {#each apps as a (a.id)}
    <div class="card app {levelClass(a.status)}">
      <div class="row between">
        <h2 style="margin:0">{a.name}</h2>
        <span class="pill {levelClass(a.status)}">{levelLabel(a.status)}</span>
      </div>
      {#if a.status !== 'ok'}
        <p style="margin:8px 0 4px"><b>{a.headline}</b></p>
        <p class="muted">{a.detail}</p>
      {/if}
      {#if a.statusPage && a.statusPage.indicator !== 'none'}
        <div class="banner warn" style="margin:8px 0">
          <div><b>{a.name} status page:</b> {a.statusPage.description}{#if a.statusPage.incident} — {a.statusPage.incident}{/if}</div>
        </div>
      {/if}
      <table>
        <tbody>
          {#each a.results as r}
            <tr>
              <td style="width:18px"><span class="dot {levelClass(r.status)}"></span></td>
              <td>{r.name}{#if r.status !== 'ok'}<br /><small class="muted">{r.detail}</small>{/if}</td>
              <td class="num">{r.ms > 0 ? Math.round(r.ms) + ' ms' : ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      <small class="muted">Checked {ago(a.at, s.now)}{#if a.since && a.status !== 'ok'} · problem since {ago(a.since, s.now)}{/if}</small>
    </div>
  {/each}
</div>

<style>
  .legend { margin: 6px 0 16px; font-size: 12.5px; }
  .app { border-top: 3px solid var(--ok); }
  .app.warn { border-top-color: var(--warn); }
  .app.bad { border-top-color: var(--bad); }
  table { margin: 8px 0; }
  td { padding: 5px 6px; }
</style>
