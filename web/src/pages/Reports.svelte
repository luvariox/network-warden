<script lang="ts">
  import { live, toasts } from '../lib/state.svelte'
  import { get, qs, type Summary } from '../lib/api'
  import { pct, ms, toLocalInput, fromLocalInput, layerNames } from '../lib/format'

  const s = $derived(live.state!)
  let from = $state(toLocalInput(Date.now() - 7 * 86400e3))
  let to = $state(toLocalInput(Date.now()))
  let dayFrom = $state('')
  let dayTo = $state('')
  let problems = $state(true)
  let privacy = $state(false)
  let layers = $state<string[]>([])
  let network = $state('')
  let networks = $state<{ key: string; name: string; current: boolean }[]>([])
  let summary = $state<Summary | null>(null)
  let loading = $state(false)

  get('/api/networks').then((n) => (networks = n ?? [])).catch(() => {})

  const params = $derived({ from: fromLocalInput(from), to: fromLocalInput(to), dayFrom, dayTo, problems, privacy, layers, network })

  async function preview() {
    loading = true
    try {
      summary = await get<Summary>('/api/summary', params)
    } catch (e) {
      toasts.error(e)
    } finally {
      loading = false
    }
  }
  let t: ReturnType<typeof setTimeout>
  $effect(() => {
    void JSON.stringify(params)
    clearTimeout(t)
    t = setTimeout(preview, 300)
  })

  function preset(days: number, evening = false) {
    from = toLocalInput(Date.now() - days * 86400e3)
    to = toLocalInput(Date.now())
    dayFrom = evening ? '19:00' : ''
    dayTo = evening ? '23:59' : ''
  }
  const layerOpts = ['link', 'lan', 'isp', 'dns', 'edge', 'region', 'app', 'game']
</script>

<h1>Reports</h1>
<p class="muted">Build a report you can show your ISP, landlord or IT team. It explains what happened in plain language, with the numbers to back it up.</p>

<div class="grid two">
  <div class="card stack">
    <h2>What to include</h2>
    <div class="row">
      <button class="small" onclick={() => preset(1)}>Last 24 h</button>
      <button class="small" onclick={() => preset(7)}>Last 7 days</button>
      <button class="small" onclick={() => preset(30)}>Last 30 days</button>
      <button class="small" onclick={() => preset(7, true)}>Evenings this week</button>
    </div>
    <div class="row">
      <label class="field"><span>From</span><input type="datetime-local" bind:value={from} /></label>
      <label class="field"><span>To</span><input type="datetime-local" bind:value={to} /></label>
    </div>
    <label class="field"><span>Only this time of day (optional)</span>
      <span class="row"><input type="time" bind:value={dayFrom} /> to <input type="time" bind:value={dayTo} />
        {#if dayFrom || dayTo}<button class="small ghost" onclick={() => { dayFrom = ''; dayTo = '' }}>Whole day</button>{/if}</span>
    </label>
    {#if networks.length > 1}
      <label class="field"><span>Network</span>
        <select bind:value={network}>
          <option value="">All networks</option>
          {#each networks as n}<option value={n.key}>{n.name}{n.current ? ' (current)' : ''}</option>{/each}
        </select>
      </label>
    {/if}
    <div>
      <small class="muted">Areas (none ticked = all):</small>
      <div class="row">
        {#each layerOpts as l}
          <label class="row lbl"><input type="checkbox" checked={layers.includes(l)} onchange={() => (layers = layers.includes(l) ? layers.filter((x) => x !== l) : [...layers, l])} />{layerNames[l]}</label>
        {/each}
      </div>
    </div>
    <label class="row"><input type="checkbox" bind:checked={problems} /> Only list problems (skip routine events)</label>
    <label class="row"><input type="checkbox" bind:checked={privacy} /> Privacy mode: hide my IP addresses and local network details</label>
    <hr />
    <div class="row">
      <a class="btn primary" href={'/api/report' + qs(params)} target="_blank" rel="noopener">Open printable report</a>
      <a class="btn" href={'/api/report' + qs({ ...params, download: true })}>Download HTML</a>
      <a class="btn" href={'/api/evidence' + qs(params)} title="Report + raw data + traceroutes in one ZIP">Evidence pack (ZIP)</a>
    </div>
    <small class="muted">Tip: in the printable report, press Ctrl+P and choose "Save as PDF".</small>
    <div class="row">
      <a class="btn small" href={'/api/export/measurements.csv' + qs({ ...params, res: 'hour' })}>Hourly data (CSV)</a>
      <a class="btn small" href={'/api/export/measurements.csv' + qs(params)}>Minute data (CSV)</a>
      <a class="btn small" href={'/api/export/events.csv' + qs(params)}>Events (CSV)</a>
    </div>
  </div>

  <div class="card">
    <h2>Preview {#if loading}<small class="muted">updating…</small>{/if}</h2>
    {#if summary}
      <div class="grid three">
        <div class="kpi"><span class="label">Uptime</span><span class="big">{pct(summary.uptimePct, 2)}</span></div>
        <div class="kpi"><span class="label">Outages</span><span class="big">{summary.outages}</span><small class="muted">{summary.downtimeMin.toFixed(0)} min total</small></div>
        <div class="kpi"><span class="label">ISP grade</span><span class="big">{summary.grade || '–'}</span></div>
      </div>
      <p style="margin-top:12px">{summary.text}</p>
      {#if summary.bullets?.length}
        <ul>{#each summary.bullets as b}<li>{b}</li>{/each}</ul>
      {/if}
      <table>
        <tbody>
          <tr><td>Evening (7–11 pm) latency</td><td class="num">{ms(summary.eveningLatMs)}</td><td class="muted">rest of day {ms(summary.restLatMs)}</td></tr>
          <tr><td>Evening packet loss</td><td class="num">{pct(summary.eveningLossPct, 2)}</td><td class="muted">rest of day {pct(summary.restLossPct, 2)}</td></tr>
          {#if summary.speedTests}<tr><td>Median download</td><td class="num">{summary.medianDownMbps.toFixed(0)} Mbps</td><td class="muted">{summary.planMbps ? pct(summary.planPct) + ' of ' + summary.planMbps + ' Mbps plan' : summary.speedTests + ' tests'}</td></tr>{/if}
          {#if summary.worstHour >= 0}<tr><td>Worst hour of day</td><td class="num">{summary.worstHour}:00</td><td></td></tr>{/if}
        </tbody>
      </table>
    {:else}
      <p class="muted">Loading…</p>
    {/if}
  </div>
</div>

<style>
  .lbl { font-size: 13px; gap: 4px; }
  ul { padding-left: 18px; }
</style>
