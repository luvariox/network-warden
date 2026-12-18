<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { post, type TargetView, type TraceResult, type OutsideView } from '../lib/api'
  import { ms, pct, levelClass, levelLabel, ago } from '../lib/format'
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
  // "is it me or the server?"
  let checking = $state('')
  const failing = (t: TargetView) => t.status === 'down' || t.status === 'bad' || t.status === 'gone'
  const theirs = (t: TargetView) => t.status === 'gone' || t.outside?.verdict === 'down' || t.outside?.verdict === 'gone'
  const verdictText: Record<string, string> = { down: 'Down for everyone', gone: 'Removed by its owner', country: 'Fails from your country only', elsewhere: 'Works for others', unknown: 'No clear answer' }
  const verdictClass: Record<string, string> = { down: 'muted', gone: 'muted', country: 'warn', elsewhere: 'bad', unknown: 'muted' }
  async function checkOutside(t: TargetView) {
    checking = t.id
    try {
      const v = await post<OutsideView>('/api/servers/outside', { id: t.id })
      toasts.show(t.name + ': ' + verdictText[v.verdict], v.verdict === 'elsewhere' ? 'error' : 'info')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    } finally {
      checking = ''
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
                {#if t.status === 'gone' && !t.outside}<br /><small class="note">This server's name no longer exists, so its owner probably removed it. It doesn't count against your network.</small>{/if}
                {#if t.outside}
                  <div class="outside">
                    <span class="pill {verdictClass[t.outside.verdict]}">{verdictText[t.outside.verdict]}</span>
                    <small>{t.outside.explain}</small>
                    <details>
                      <summary><small class="muted">Tested from outside {ago(t.outside.at)} by Globalping</small></summary>
                      <ul>
                        {#each t.outside.probes as p}
                          <li><small><span class={p.ok ? 'ok' : 'bad'}>{p.ok ? '✓' : '✗'}</span> {p.country}{p.city ? ', ' + p.city : ''}{p.network ? ' · ' + p.network : ''}{p.detail ? ' · ' + p.detail : ''}</small></li>
                        {/each}
                      </ul>
                    </details>
                  </div>
                {:else if failing(t) && t.failingSince}
                  <br /><small class="muted">Failing since {ago(t.failingSince)}.</small>
                {/if}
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
                {#if failing(t) && t.status !== 'gone'}
                  <button class="small" disabled={checking === t.id} onclick={() => checkOutside(t)} title="Ask test points in your country and abroad whether they can reach it">{checking === t.id ? 'Checking… (up to 30 s)' : 'Check from outside'}</button>
                {/if}
                {#if t.auto}
                  <button class="small ghost" title="Keep this server" onclick={() => pin(t)}>Keep</button>
                {/if}
                {#if t.auto || theirs(t)}
                  <button class="small ghost" title="Stop checking this server" aria-label="Stop checking {t.name}" onclick={() => hide(t)}>✕</button>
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
  .outside { margin-top: 4px; display: flex; flex-direction: column; gap: 2px; max-width: 520px; }
  .outside ul { margin: 2px 0 0; padding-left: 16px; }
  .note { display: inline-block; margin-top: 3px; background: var(--panel-2); padding: 2px 6px; border-radius: 4px; }
</style>
