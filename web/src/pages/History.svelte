<script lang="ts">
  import type uPlot from 'uplot'
  import { live, toasts } from '../lib/state.svelte'
  import { get, type Series, type HeatCell, type Summary } from '../lib/api'
  import { ms, pct, toLocalInput, fromLocalInput, levelClass } from '../lib/format'
  import Chart from '../components/Chart.svelte'

  const s = $derived(live.state!)

  // ----- which statistics to draw (Recommended / Reset) -----
  const allStats = [
    { id: 'avg', label: 'Average latency', hint: 'Typical delay' },
    { id: 'band', label: 'Spread band (best–worst)', hint: 'Shaded area: how much latency swings within each minute' },
    { id: 'p95', label: '95th percentile', hint: 'The slow end: what you feel during lag spikes' },
    { id: 'jitter', label: 'Jitter', hint: 'Matters for calls and games' },
    { id: 'loss', label: 'Packet loss', hint: 'Lost replies; the most important sign of trouble' },
  ]
  const recommended = ['avg', 'band', 'loss']
  let stats = $state<string[]>(JSON.parse(localStorage.getItem('nw-hist-stats') || 'null') ?? recommended)
  $effect(() => localStorage.setItem('nw-hist-stats', JSON.stringify(stats)))

  // ----- range -----
  const ranges = [
    { id: '1h', label: 'Last hour', ms: 3600e3 },
    { id: '6h', label: '6 hours', ms: 6 * 3600e3 },
    { id: '24h', label: '24 hours', ms: 24 * 3600e3 },
    { id: '7d', label: '7 days', ms: 7 * 86400e3 },
    { id: '30d', label: '30 days', ms: 30 * 86400e3 },
    { id: 'custom', label: 'Custom', ms: 0 },
  ]
  let range = $state('24h')
  let customFrom = $state(toLocalInput(Date.now() - 86400e3))
  let customTo = $state(toLocalInput(Date.now()))

  // ----- targets -----
  const defaultTargets = () => {
    const pick = (g: string) => s.targets.filter((t) => t.group === g && t.enabled).slice(0, 2).map((t) => t.id)
    return [...pick('lan'), ...pick('isp'), ...pick('edge')].slice(0, 4)
  }
  const saved: string[] = JSON.parse(localStorage.getItem('nw-hist-targets') || 'null') ?? []
  let selected = $state<string[]>(saved.length ? saved : defaultTargets())
  $effect(() => localStorage.setItem('nw-hist-targets', JSON.stringify(selected)))
  let picker = $state(false)

  let series = $state<Series[]>([])
  let heat = $state<HeatCell[]>([])
  let heatMetric = $state<'loss' | 'avg'>('loss')
  let loading = $state(false)
  let cmp = $state<{ a: Summary; b: Summary } | null>(null)

  function span(): [number, number] {
    if (range === 'custom') return [fromLocalInput(customFrom), fromLocalInput(customTo)]
    const r = ranges.find((x) => x.id === range)!
    return [Date.now() - r.ms, Date.now()]
  }

  async function load() {
    loading = true
    const [from, to] = span()
    try {
      const [ser, hm] = await Promise.all([
        get<Series[]>('/api/history', { ids: selected, from, to }),
        get<HeatCell[]>('/api/heatmap', { ids: selected, from: Math.min(from, to - 28 * 86400e3), to }),
      ])
      series = ser
      heat = hm
    } catch (e) {
      toasts.error(e)
    } finally {
      loading = false
    }
  }

  async function compare() {
    const [from, to] = span()
    const len = to - from
    try {
      const [a, b] = await Promise.all([get<Summary>('/api/summary', { from, to }), get<Summary>('/api/summary', { from: from - len, to: from })])
      cmp = { a, b }
    } catch (e) {
      toasts.error(e)
    }
  }

  $effect(() => {
    void range, customFrom, customTo, selected.length
    load()
  })

  // ----- chart data -----
  const palette = ['#2f6fed', '#e8590c', '#2b8a3e', '#ae3ec9', '#0c8599', '#c92a2a', '#5c940d', '#862e9c']

  const built = $derived.by(() => {
    const ts = new Set<number>()
    for (const sr of series) for (const p of sr.points) ts.add(p[0] as number)
    const xs = [...ts].sort((a, b) => a - b)
    const idx = new Map(xs.map((t, i) => [t, i]))
    const col = (sr: Series, k: number) => {
      const out: (number | null)[] = new Array(xs.length).fill(null)
      for (const p of sr.points) out[idx.get(p[0] as number)!] = p[k] as number | null
      return out
    }
    const latData: (number | null)[][] = [xs.map((t) => t / 1000)]
    const latSeries: uPlot.Series[] = [{}]
    const bands: uPlot.Band[] = []
    const lossData: (number | null)[][] = [xs.map((t) => t / 1000)]
    const lossSeries: uPlot.Series[] = [{}]
    series.forEach((sr, i) => {
      const c = palette[i % palette.length]
      if (stats.includes('band') && series.length <= 4) {
        latData.push(col(sr, 3), col(sr, 2))
        const hi = latSeries.length
        latSeries.push({ label: sr.name + ' worst', stroke: 'transparent', points: { show: false } }, { label: sr.name + ' best', stroke: 'transparent', points: { show: false } })
        bands.push({ series: [hi, hi + 1], fill: c + '22' })
      }
      if (stats.includes('avg')) {
        latData.push(col(sr, 1))
        latSeries.push({ label: sr.name, stroke: c, width: 1.6, points: { show: false }, value: (_u, v) => ms(v) })
      }
      if (stats.includes('p95')) {
        latData.push(col(sr, 5))
        latSeries.push({ label: sr.name + ' 95%', stroke: c, dash: [5, 4], width: 1.2, points: { show: false }, value: (_u, v) => ms(v) })
      }
      if (stats.includes('jitter')) {
        latData.push(col(sr, 6))
        latSeries.push({ label: sr.name + ' jitter', stroke: c, dash: [1, 3], width: 1.2, points: { show: false }, value: (_u, v) => ms(v) })
      }
      lossData.push(col(sr, 7))
      lossSeries.push({ label: sr.name, stroke: c, fill: c + '33', width: 1, points: { show: false }, value: (_u, v) => (v == null ? '–' : pct(v, 1)) })
    })
    return { latData, latSeries, bands, lossData, lossSeries }
  })

  const latOpts = $derived<Omit<uPlot.Options, 'width' | 'height'>>({
    series: built.latSeries,
    bands: built.bands,
    scales: { x: { time: true }, y: { range: (_u, _min, max) => [0, Math.max(max ?? 10, 10) * 1.05] } },
    axes: [{}, { label: 'ms', size: 55 }],
    legend: { show: false },
    cursor: { drag: { x: true, y: false } },
  })
  const lossOpts = $derived<Omit<uPlot.Options, 'width' | 'height'>>({
    series: built.lossSeries,
    scales: { x: { time: true }, y: { range: (_u, _min, max) => [0, Math.max(max ?? 1, 1) * 1.1] } },
    axes: [{}, { label: '% loss', size: 55 }],
    legend: { show: false },
  })

  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
  const heatMax = $derived(Math.max(...heat.map((h) => (heatMetric === 'loss' ? h.loss : h.avg)), heatMetric === 'loss' ? 1 : 20))
  function heatColor(h: HeatCell) {
    if (!h.n) return 'var(--panel-2)'
    const v = heatMetric === 'loss' ? h.loss : h.avg
    const f = Math.min(1, v / heatMax)
    const hue = 130 - f * 130
    return `hsl(${hue} 65% ${48 + (1 - f) * 12}%)`
  }

  function toggle(id: string) {
    selected = selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]
  }
</script>

<h1>History</h1>
<p class="muted">How your connection behaved over time. Drag across a chart to zoom in; double-click to zoom out.</p>

<div class="card">
  <div class="row">
    {#each ranges as r}
      <button class:primary={range === r.id} onclick={() => (range = r.id)}>{r.label}</button>
    {/each}
    {#if range === 'custom'}
      <input type="datetime-local" bind:value={customFrom} /> to <input type="datetime-local" bind:value={customTo} />
    {/if}
    <span class="spacer"></span>
    <button onclick={() => (picker = !picker)}>Servers ({selected.length}) ▾</button>
  </div>
  {#if picker}
    <div class="picker">
      {#each s.groups as g}
        {@const ts = s.targets.filter((t) => t.group === g.id && t.enabled)}
        {#if ts.length}
          <div>
            <b>{g.name}</b>
            {#each ts as t}
              <label class="row"><input type="checkbox" checked={selected.includes(t.id)} onchange={() => toggle(t.id)} />{t.name}</label>
            {/each}
          </div>
        {/if}
      {/each}
      <div class="row"><button class="small" onclick={() => (selected = defaultTargets())}>Recommended servers</button><button class="small" onclick={() => (selected = [])}>Clear</button></div>
    </div>
  {/if}
  <div class="row statsel">
    <small class="muted">Show:</small>
    {#each allStats as st}
      <label class="row" title={st.hint}><input type="checkbox" checked={stats.includes(st.id)} onchange={() => (stats = stats.includes(st.id) ? stats.filter((x) => x !== st.id) : [...stats, st.id])} />{st.label}</label>
    {/each}
    <button class="small" onclick={() => (stats = [...recommended])}>Recommended</button>
    <button class="small ghost" onclick={() => (stats = [...recommended])} title="Back to the default view">Reset</button>
  </div>
</div>

<div class="card section">
  <h2>Latency {#if loading}<small class="muted">loading…</small>{/if}</h2>
  {#if !series.length && !loading}
    <div class="empty">No data for this range yet. Pick servers or a longer range.</div>
  {:else}
    <Chart opts={latOpts} data={built.latData as uPlot.AlignedData} height={300} />
    <div class="row legend">
      {#each series as sr, i}<span class="row"><span class="sw" style="background:{palette[i % palette.length]}"></span>{sr.name}</span>{/each}
      {#if stats.includes('p95')}<small class="muted">dashed = 95th percentile</small>{/if}
      {#if stats.includes('jitter')}<small class="muted">dotted = jitter</small>{/if}
      {#if stats.includes('band') && series.length <= 4}<small class="muted">shaded = best–worst in each {series[0]?.res ?? 'minute'}</small>{/if}
      {#if stats.includes('band') && series.length > 4}<small class="muted">(bands hidden with more than 4 servers)</small>{/if}
    </div>
  {/if}
</div>

{#if stats.includes('loss') && series.length}
  <div class="card section">
    <h2>Packet loss</h2>
    <Chart opts={lossOpts} data={built.lossData as uPlot.AlignedData} height={160} />
  </div>
{/if}

<div class="grid two section">
  <div class="card">
    <div class="row between">
      <h2>When problems happen</h2>
      <select bind:value={heatMetric}><option value="loss">Packet loss</option><option value="avg">Latency</option></select>
    </div>
    <p class="muted">Hour of day × weekday over the last 4 weeks. Red hours are when your connection is usually worst; evenings are typical for busy ISPs.</p>
    <div class="heat">
      <div></div>
      {#each Array(24) as _, h}<div class="hh">{h % 3 === 0 ? h : ''}</div>{/each}
      {#each days as d, di}
        <div class="hd">{d}</div>
        {#each Array(24) as _, h}
          {@const c = heat.find((x) => x.day === di && x.hour === h)}
          <div class="cell" style="background:{c ? heatColor(c) : 'var(--panel-2)'}" title={c && c.n ? `${d} ${h}:00 — ${heatMetric === 'loss' ? pct(c.loss, 2) + ' loss' : ms(c.avg)}` : 'no data'}></div>
        {/each}
      {/each}
    </div>
  </div>

  <div class="card">
    <div class="row between"><h2>Compare with the period before</h2><button onclick={compare}>Compare</button></div>
    {#if cmp}
      {@const rows = [
        ['Uptime', pct(cmp.a.uptimePct, 2), pct(cmp.b.uptimePct, 2)],
        ['Outages', String(cmp.a.outages), String(cmp.b.outages)],
        ['Downtime', cmp.a.downtimeMin.toFixed(0) + ' min', cmp.b.downtimeMin.toFixed(0) + ' min'],
        ['Problems', String(cmp.a.issues), String(cmp.b.issues)],
        ['Evening latency', ms(cmp.a.eveningLatMs), ms(cmp.b.eveningLatMs)],
        ['Evening loss', pct(cmp.a.eveningLossPct, 2), pct(cmp.b.eveningLossPct, 2)],
        ['Median download', cmp.a.medianDownMbps ? cmp.a.medianDownMbps.toFixed(0) + ' Mbps' : '–', cmp.b.medianDownMbps ? cmp.b.medianDownMbps.toFixed(0) + ' Mbps' : '–'],
        ['ISP grade', cmp.a.grade || '–', cmp.b.grade || '–'],
      ]}
      <table>
        <thead><tr><th></th><th class="num">This period</th><th class="num">Period before</th></tr></thead>
        <tbody>
          {#each rows as r}<tr><td>{r[0]}</td><td class="num">{r[1]}</td><td class="num muted">{r[2]}</td></tr>{/each}
        </tbody>
      </table>
      <p class="muted" style="margin-top:8px">{cmp.a.text}</p>
    {:else}
      <p class="muted">See whether things got better or worse compared with the same length of time just before.</p>
    {/if}
  </div>
</div>

<style>
  .picker { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--line); max-height: 340px; overflow-y: auto; }
  .picker label { font-size: 13px; padding: 2px 0; gap: 6px; flex-wrap: nowrap; }
  .statsel { margin-top: 12px; font-size: 13px; }
  .statsel label { gap: 5px; }
  .legend { gap: 14px; margin-top: 8px; font-size: 12.5px; }
  .legend .row { gap: 5px; }
  .sw { width: 12px; height: 3px; border-radius: 2px; display: inline-block; }
  .heat { display: grid; grid-template-columns: 34px repeat(24, 1fr); gap: 2px; font-size: 11px; }
  .cell { height: 18px; border-radius: 3px; }
  .hh { text-align: center; color: var(--muted); }
  .hd { color: var(--muted); }
</style>
