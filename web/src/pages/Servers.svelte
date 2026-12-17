<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { post, type TargetView, type TraceResult } from '../lib/api'
  import { ms, pct, levelClass, levelLabel } from '../lib/format'
  import Spark from '../components/Spark.svelte'
  import TraceView from '../components/TraceView.svelte'

  const s = $derived(live.state!)
  let filter = $state('')
  let problemsOnly = $state(false)
  let trace = $state<TraceResult | null>(null)
  let tracing = $state('')

  const groups = $derived(
    s.groups
      .map((g) => ({
        g,
        targets: s.targets.filter(
          (t) =>
            t.group === g.id &&
            t.enabled &&
            (!problemsOnly || (t.status !== 'ok' && t.status !== 'unknown')) &&
            (!filter || (t.name + ' ' + t.host).toLowerCase().includes(filter.toLowerCase())),
        ),
      }))
      .filter((x) => x.targets.length),
  )

  async function runTrace(t: TargetView) {
    tracing = t.id
    trace = null
    try {
      trace = await post<TraceResult>('/api/trace', { id: t.id })
    } catch (e) {
      toasts.error(e)
    } finally {
      tracing = ''
    }
  }
  async function hide(t: TargetView) {
    if (!confirm(`Stop checking "${t.name}"? You can bring automatic servers back under Settings → Servers.`)) return
    try {
      await post('/api/target/hide', { id: t.id })
      toasts.show('Removed ' + t.name)
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  async function pin(t: TargetView) {
    try {
      await post('/api/target/pin', { id: t.id })
      toasts.show(t.name + ' will be kept even if discovery changes')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
</script>

<div class="row between">
  <div>
    <h1>Servers</h1>
    <p class="muted">Every server Network Warden is checking right now, grouped from your PC outwards. Numbers cover the last {s.groups.length ? '90 seconds' : ''}.</p>
  </div>
  <div class="row">
    <input placeholder="Search servers" bind:value={filter} />
    <label class="row"><input type="checkbox" bind:checked={problemsOnly} /> Problems only</label>
    <a class="btn" href="/settings?tab=servers" onclick={(e) => { e.preventDefault(); router.go('/settings?tab=servers') }}>Add or remove</a>
  </div>
</div>

{#if trace}
  <div class="card section">
    <div class="row between"><h2>Route to {trace.targetName}</h2><button class="small" onclick={() => (trace = null)}>Close</button></div>
    <TraceView {trace} />
  </div>
{/if}

{#each groups as { g, targets } (g.id)}
  <div class="card section">
    <div class="row between">
      <div class="row"><span class="dot {levelClass(g.layer.level)}"></span><h2 style="margin:0">{g.name}</h2></div>
      <small class="muted">{g.layer.summary} · every {g.intervalSec}s</small>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Server</th><th>Status</th><th class="num">Avg</th><th class="num">Normal</th><th class="num">95%</th><th class="num">Jitter</th><th class="num">Loss</th><th>Last few minutes</th><th></th></tr>
        </thead>
        <tbody>
          {#each targets as t (t.id)}
            <tr>
              <td>
                {t.name}
                {#if t.auto}<span class="pill muted" title="Found automatically for your network">auto</span>{/if}
                <br /><small class="muted mono">{t.method}{t.port ? ' ' + t.port : ''} · {t.host}</small>
                {#if t.detail}<br /><small class="muted">{t.detail}</small>{/if}
              </td>
              <td><span class="pill {levelClass(t.status)}">{levelLabel(t.status)}</span></td>
              <td class="num">{ms(t.stats.avg)}</td>
              <td class="num muted">{ms(t.baseline)}</td>
              <td class="num">{ms(t.stats.p95)}</td>
              <td class="num">{ms(t.stats.jitter)}</td>
              <td class="num" class:bad={t.stats.loss > 0}>{t.stats.n ? pct(t.stats.loss, 1) : '–'}</td>
              <td><Spark points={t.spark ?? []} /></td>
              <td class="actions">
                {#if t.method === 'icmp' || t.method === 'tcp' || t.method === 'http' || t.method === 'udp' || t.method === 'dns'}
                  <button class="small" disabled={!!tracing} onclick={() => runTrace(t)}>{tracing === t.id ? 'Tracing…' : 'Trace route'}</button>
                {/if}
                {#if t.auto}
                  <button class="small ghost" title="Keep this server" onclick={() => pin(t)}>Keep</button>
                  <button class="small ghost" title="Stop checking" onclick={() => hide(t)}>✕</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>
{:else}
  <div class="card empty section">No servers match.</div>
{/each}

<style>
  td.bad { color: var(--bad); font-weight: 600; }
  .actions { white-space: nowrap; text-align: right; }
</style>
