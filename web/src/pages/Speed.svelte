<script lang="ts">
  import type uPlot from 'uplot'
  import { live, router, toasts } from '../lib/state.svelte'
  import { get, post, type SpeedResult } from '../lib/api'
  import { mbps, ms, mb, pct, dateTime } from '../lib/format'
  import Chart from '../components/Chart.svelte'

  const s = $derived(live.state!)
  const sp = $derived(s.speed)
  let mode = $state<'quick' | 'standard' | 'full'>('standard')
  const routeOrder = ['isp', 'exchange', 'cache', 'intl']
  const routeName: Record<string, string> = { isp: 'Inside your ISP', exchange: 'Local exchange', cache: 'Caches', intl: 'International' }
  let history = $state<SpeedResult[]>([])
  let shown = $state<SpeedResult | null>(null)
  const result = $derived(shown ?? sp.last ?? null)

  const modes = [
    { id: 'quick', name: 'Quick', desc: 'Download & upload, ~20 seconds' },
    { id: 'standard', name: 'Standard', desc: 'Adds latency under load and in-country vs international, ~45 seconds' },
    { id: 'full', name: 'Full', desc: 'Speed by route: inside your ISP, your country\'s exchange, caches and abroad. ~2 minutes' },
  ] as const

  async function loadHistory() {
    try {
      history = (await get<SpeedResult[]>('/api/speed/history')) ?? []
    } catch {
      /* ignore */
    }
  }
  loadHistory()
  let wasRunning = false
  $effect(() => {
    if (wasRunning && !sp.running) loadHistory()
    wasRunning = sp.running
    live.setFast(sp.running)
  })

  async function start() {
    try {
      shown = null
      await post('/api/speed/start', { mode })
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  async function stop() {
    try {
      await post('/api/speed/stop')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }

  const chart = $derived.by(() => {
    const h = [...history].filter((r) => !r.error).sort((a, b) => a.at - b.at)
    return {
      data: [h.map((r) => r.at / 1000), h.map((r) => r.downMbps || null), h.map((r) => r.upMbps || null)] as uPlot.AlignedData,
      opts: {
        series: [{}, { label: 'Download', stroke: '#2f6fed', width: 2, points: { size: 6 } }, { label: 'Upload', stroke: '#2b8a3e', width: 2, points: { size: 6 } }],
        scales: { x: { time: true }, y: { range: (_u: uPlot, _a: number | null, max: number | null) => [0, Math.max(max ?? 10, 10) * 1.1] } },
        axes: [{}, { label: 'Mbps', size: 55 }],
      } as Omit<uPlot.Options, 'width' | 'height'>,
    }
  })

  const gradeHelp: Record<string, string> = {
    A: 'Great: calls and games stay smooth even while downloading.',
    B: 'Good: small slow-down while the line is busy.',
    C: 'Fair: calls may stutter when someone downloads.',
    D: 'Poor: noticeable lag when the connection is busy ("bufferbloat").',
    F: 'Bad: the connection becomes very laggy under load.',
  }
</script>

<h1>Speed test</h1>
<p class="muted">Measures more than raw speed: how your connection behaves while busy, in-country vs international, and how stable it is.</p>

<div class="card">
  {#if sp.running}
    <div class="row between">
      <div>
        <h2 style="margin:0">{sp.progress.phase || 'Starting…'}</h2>
        <small class="muted">{mb(sp.progress.dataMB)} used so far</small>
      </div>
      <div class="row">
        {#if sp.progress.liveMbps > 0}<span class="big">{mbps(sp.progress.liveMbps)}</span>{/if}
        {#if sp.progress.liveMs > 0}<span class="muted">{ms(sp.progress.liveMs)}</span>{/if}
        <button class="danger" onclick={stop}>Stop</button>
      </div>
    </div>
    <div class="bar"><div style="width:{Math.round(sp.progress.fraction * 100)}%"></div></div>
  {:else}
    <div class="grid three">
      {#each modes as m}
        <label class="mode" class:active={mode === m.id}>
          <input type="radio" name="mode" value={m.id} bind:group={mode} />
          <b>{m.name}</b>
          <small class="muted">{m.desc}</small>
          <small>Uses about <b>{mb(sp.estimateMB[m.id])}</b></small>
        </label>
      {/each}
    </div>
    <div class="row" style="margin-top:14px">
      <button class="primary" onclick={start}>Start {mode} test</button>
      {#if sp.metered === 'fixed' || sp.metered === 'variable'}<span class="pill warn">This connection is set as metered in Windows</span>{/if}
      {#if sp.capMB > 0}<small class="muted">Monthly test budget: {mb(sp.monthMB)} of {mb(sp.capMB)} used</small>{:else}<small class="muted">Tests this month used {mb(sp.monthMB)}</small>{/if}
      <span class="spacer"></span>
      <a href="/settings?tab=speed" onclick={(e) => { e.preventDefault(); router.go('/settings?tab=speed') }}>Plan speed, schedule & limits</a>
    </div>
  {/if}
</div>

{#if result}
  <div class="card section">
    <div class="row between">
      <h2 style="margin:0">{shown ? 'Test from ' + dateTime(result.at) : 'Latest result'} <small class="muted">· {result.mode} · {dateTime(result.at)}</small></h2>
      {#if shown}<button class="small" onclick={() => (shown = null)}>Back to latest</button>{/if}
    </div>
    {#if result.error}
      <div class="banner bad" style="margin-top:10px">{result.error}</div>
    {:else}
      {#if result.stopped}<p class="muted">Stopped early; results are partial.</p>{/if}
      <div class="grid four" style="margin-top:12px">
        <div class="kpi"><span class="label">Download</span><span class="big">{mbps(result.downMbps)}</span>{#if result.planPct}<small class="muted">{pct(result.planPct)} of your plan</small>{/if}</div>
        <div class="kpi"><span class="label">Upload</span><span class="big">{mbps(result.upMbps)}</span></div>
        <div class="kpi"><span class="label">Latency idle → busy</span><span class="big">{ms(result.idleMs)} → {ms(Math.max(result.downLoadedMs, result.upLoadedMs))}</span><small class="muted">+{ms(result.bloatMs)} while busy</small></div>
        <div class="kpi"><span class="label">Responsiveness</span><span class="big">{result.grade || '–'}</span><small class="muted">{result.rpm ? result.rpm + ' RPM · ' + result.rpmLabel : ''}</small></div>
      </div>
      {#if result.grade}<p class="muted" style="margin-top:8px">{gradeHelp[result.grade] ?? ''}</p>{/if}
      {#if result.routes?.length}
        <h3 style="margin:14px 0 4px">Speed by route</h3>
        <p class="muted small" style="margin:0 0 6px">Where your traffic goes changes the speed. Many ISPs are fast inside the country and slower abroad.</p>
        <div class="grid four">
          {#each routeOrder as r}
            {@const x = result.routes.find((v) => v.route === r)}
            {#if x}
              <div class="kpi" title={x.server}><span class="label">{routeName[r]}</span><b>{mbps(x.mbps)}</b><small class="muted">{x.note || x.server}</small></div>
            {/if}
          {/each}
        </div>
        {#if !result.routes.some((v) => v.route === 'isp') && result.mode === 'full'}
          <p class="muted small" style="margin:6px 0 0">No public speed test server was found inside your own ISP, so "inside your ISP" can't be measured separately. The local exchange result is the closest.</p>
        {/if}
      {/if}
      <div class="grid four" style="margin-top:6px">
        {#if result.domesticDownMbps}<div class="kpi"><span class="label">In-country download</span><b>{mbps(result.domesticDownMbps)}</b></div>{/if}
        {#if result.intlDownMbps}<div class="kpi"><span class="label">International download</span><b>{mbps(result.intlDownMbps)}</b></div>{/if}
        {#if result.singleMbps}<div class="kpi"><span class="label">Single connection</span><b>{mbps(result.singleMbps)}</b><small class="muted">what one download gets</small></div>{/if}
        <div class="kpi" title={result.noLoadVerdict ? 'Every measurement was too short to judge this (a few seconds). Run a Full test, or raise the data limit in Settings.' : ''}><span class="label">Loss under load</span><b>{result.noLoadVerdict ? '–' : pct(result.lossUnderLoadPct, 1)}</b>{#if result.noLoadVerdict}<small class="muted">too short to judge</small>{/if}</div>
        <div class="kpi" title={result.noLoadVerdict ? 'Every measurement was too short to judge this (a few seconds). Run a Full test, or raise the data limit in Settings.' : ''}><span class="label">Stability</span><b>{!result.noLoadVerdict && result.stability ? result.stability + '/100' : '–'}</b>{#if result.noLoadVerdict}<small class="muted">too short to judge</small>{/if}</div>
        <div class="kpi"><span class="label">Jitter (idle)</span><b>{ms(result.idleJitterMs)}</b></div>
        <div class="kpi"><span class="label">Data used</span><b>{mb(result.dataMB)}</b></div>
      </div>
      {#if result.phases?.length}
        <details style="margin-top:12px">
          <summary>Each measurement ({result.phases.length})</summary>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Server</th><th>Direction</th><th class="num">Streams</th><th class="num">Speed</th><th class="num">Latency while busy</th><th class="num">Loss</th><th class="num">Stability</th></tr></thead>
              <tbody>
                {#each result.phases as p}
                  <tr>
                    <td>{p.server} <small class="muted">{p.provider}{p.route ? ' · ' + routeName[p.route] : p.domestic ? ' · in-country' : ''}</small>{#if p.error}<br /><small class="muted">{p.error}</small>{/if}{#if p.limited}<br /><small class="muted">shortened to {p.seconds ? p.seconds + ' s ' : ''}to stay within the data limit (Settings → Speed test)</small>{/if}</td>
                    <td>{p.direction}</td><td class="num">{p.streams}</td><td class="num">{mbps(p.mbps)}</td>
                    <td class="num">{ms(p.loadedMs)}</td><td class="num" title={p.short ? 'Too short to judge' : ''}>{p.short ? '–' : pct(p.lossPct, 1)}</td><td class="num" title={p.short ? 'Too short to judge' : ''}>{p.short ? '–' : p.stability || '–'}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </details>
      {/if}
    {/if}
  </div>
{/if}

<div class="card section">
  <h2>Past tests</h2>
  {#if history.length > 1}
    <Chart opts={chart.opts} data={chart.data} height={220} />
  {/if}
  {#if !history.length}
    <p class="muted">No tests yet.</p>
  {:else}
    <div class="table-wrap">
      <table>
        <thead><tr><th>When</th><th>Type</th><th class="num">Download</th><th class="num">Upload</th><th class="num">Idle</th><th class="num">Busy</th><th>Grade</th><th></th></tr></thead>
        <tbody>
          {#each history.slice(0, 50) as r}
            <tr>
              <td>{dateTime(r.at)}{#if r.legacy} <span class="pill muted">NetPulse</span>{/if}</td>
              <td>{r.mode || '–'} <small class="muted">{r.trigger}</small></td>
              {#if r.error}<td colspan="5" class="muted">{r.error}</td>{:else}
                <td class="num">{mbps(r.downMbps)}</td><td class="num">{mbps(r.upMbps)}</td><td class="num">{ms(r.idleMs)}</td>
                <td class="num">{ms(Math.max(r.downLoadedMs || 0, r.upLoadedMs || 0))}</td><td>{r.grade || '–'}</td>
              {/if}
              <td><button class="small ghost" onclick={() => { shown = r; scrollTo(0, 0) }}>Details</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<style>
  .mode { border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; display: flex; flex-direction: column; gap: 4px; cursor: pointer; }
  .mode.active { border-color: var(--accent); background: var(--accent-soft); }
  .mode input { display: none; }
  .bar { height: 8px; background: var(--panel-2); border-radius: 8px; margin-top: 14px; overflow: hidden; }
  .bar div { height: 100%; background: var(--accent); transition: width 0.4s; }
</style>
