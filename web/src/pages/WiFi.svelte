<script lang="ts">
  // Wi-Fi analyzer: your connection over time, nearby networks, channel crowding
  // and a suggested channel. Everything comes from this PC's Wi-Fi adapter.
  import uPlot from 'uplot'
  import { get, post, type WiFiPage, type WiFiAP, type BandAnalysis } from '../lib/api'
  import { toasts } from '../lib/state.svelte'
  import { ago, mbps } from '../lib/format'
  import Chart from '../components/Chart.svelte'
  import LocationNotice from '../components/LocationNotice.svelte'

  let page = $state<WiFiPage | null>(null)
  let scanning = $state(false)
  let band = $state(0)
  let sortBy = $state<'signal' | 'channel' | 'name'>('signal')

  async function load() {
    try {
      page = await get<WiFiPage>('/api/wifi')
      if (!band) band = page.info.bandGHz || page.analysis.bands[0]?.bandGHz || 0
    } catch (e) {
      toasts.error(e)
    }
  }
  async function scan() {
    scanning = true
    try {
      page = await post<WiFiPage>('/api/wifi/scan', {})
      if (page.scanError) toasts.show('Scan: ' + page.scanError, 'error')
      if (!band) band = page.info.bandGHz || page.analysis.bands[0]?.bandGHz || 0
    } catch (e) {
      toasts.error(e)
    } finally {
      scanning = false
    }
  }
  $effect(() => {
    load()
    const t = setInterval(load, 15000)
    return () => clearInterval(t)
  })

  const info = $derived(page?.info)
  const cur = $derived<BandAnalysis | undefined>(page?.analysis.bands.find((b) => b.bandGHz === band))
  const maxLoad = $derived(Math.max(1, ...(cur?.channels.map((c) => c.load) ?? [1])))
  const nearby = $derived.by(() => {
    const list = (page?.info.neighbours ?? []).filter((n) => !band || n.bandGHz === band)
    const by: Record<string, (a: WiFiAP, b: WiFiAP) => number> = {
      signal: (a, b) => b.rssi - a.rssi,
      channel: (a, b) => a.channel - b.channel || b.rssi - a.rssi,
      name: (a, b) => (a.ssid || '~').localeCompare(b.ssid || '~'),
    }
    return [...list].sort(by[sortBy])
  })

  function bars(rssi: number) {
    return rssi >= -55 ? 4 : rssi >= -65 ? 3 : rssi >= -75 ? 2 : rssi >= -85 ? 1 : 0
  }
  function quality(rssi: number) {
    if (!rssi) return ''
    return rssi >= -55 ? 'Excellent' : rssi >= -65 ? 'Good' : rssi >= -72 ? 'Fair' : rssi >= -80 ? 'Weak' : 'Very weak'
  }

  // signal over the last 24 hours
  const chart = $derived.by(() => {
    const h = page?.history ?? []
    const data: uPlot.AlignedData = [h.map((s) => s.t / 1000), h.map((s) => s.signal), h.map((s) => s.rx || null)]
    const opts: Omit<uPlot.Options, 'width' | 'height'> = {
      series: [
        {},
        { label: 'Signal', stroke: '#2f6fed', width: 1.6, scale: '%', points: { show: false }, value: (_u, v) => (v == null ? '–' : v + '%') },
        { label: 'Link speed', stroke: '#2b8a3e', width: 1.2, dash: [4, 3], scale: 'mbps', points: { show: false }, value: (_u, v) => (v == null ? '–' : mbps(v)) },
      ],
      scales: { '%': { range: [0, 100] } },
      axes: [{}, { scale: '%', values: (_u, v) => v.map((x) => x + '%') }, { scale: 'mbps', side: 1, grid: { show: false }, values: (_u, v) => v.map((x) => x + '') }],
    }
    return { data, opts }
  })
  const roams = $derived((page?.history ?? []).filter((s) => s.roamed).length)
  const weakMins = $derived((page?.history ?? []).filter((s) => s.rssi && s.rssi < -75).length)
</script>

<div class="head">
  <div>
    <h1>Wi-Fi</h1>
    <p class="muted">Your Wi-Fi signal over time, the networks around you, and which channel is quietest. Worked out on this PC; nothing is sent anywhere.</p>
  </div>
  {#if info?.present}
    <button onclick={scan} disabled={scanning} title="Asks your Wi-Fi adapter to look for networks now">{scanning ? 'Scanning…' : 'Scan now'}</button>
  {/if}
</div>

{#if !page}
  <div class="card empty">Loading…</div>
{:else if !info?.present}
  <div class="card empty">
    <b>This PC has no Wi-Fi adapter</b> (or Windows' Wi-Fi service is off), so there's nothing to analyse. If you use Ethernet, that's the better connection anyway.
  </div>
{:else}
  {#if info.locationBlocked}
    <LocationNotice />
  {/if}

  <div class="card section">
    <h2>Your connection</h2>
    {#if !info.connected}
      <p class="muted">Not connected to Wi-Fi right now{info.interface ? ' (' + info.interface + ')' : ''}. Nearby networks are still listed below.</p>
    {:else if !info.locationBlocked}
      <div class="grid four">
        <div class="kpi"><span class="label">Network</span><b>{info.ssid}</b><small class="muted">{info.security}</small></div>
        <div class="kpi"><span class="label">Signal</span><span class="big">{info.signalPct}%</span><small class="muted">{info.rssi ? info.rssi + ' dBm · ' + quality(info.rssi) : ''}</small></div>
        <div class="kpi"><span class="label">Band & channel</span><b>{info.bandGHz} GHz · channel {info.channel}</b><small class="muted">{info.widthMHz ? info.widthMHz + ' MHz wide · ' : ''}{info.phy}</small></div>
        <div class="kpi"><span class="label">Link speed</span><b>↓ {mbps(info.rxMbps)} ↑ {mbps(info.txMbps)}</b><small class="muted">between this PC and the router</small></div>
      </div>
    {/if}
    {#if page.history.length > 1}
      <h3>Last 24 hours</h3>
      <Chart opts={chart.opts} data={chart.data} height={200} />
      <p class="muted small">
        Each point is the weakest moment of that minute.
        {#if roams}Moved between access points {roams} time(s).{/if}
        {#if weakMins}Weak signal (below −75 dBm) for {weakMins} minute(s).{/if}
      </p>
    {/if}
  </div>

  {#if page.analysis.tips?.length}
    <div class="card section">
      <h2>Suggestions</h2>
      <ul class="tips">{#each page.analysis.tips as t}<li>{t}</li>{/each}</ul>
    </div>
  {/if}

  {#if page.analysis.bands.length}
    <div class="card section">
      <div class="row between">
        <h2>Channels</h2>
        <div class="seg">
          {#each page.analysis.bands as b}
            <button class:active={band === b.bandGHz} onclick={() => (band = b.bandGHz)}>{b.bandGHz} GHz <small>({b.networks})</small></button>
          {/each}
        </div>
      </div>
      {#if cur}
        {#if cur.advice}
          <div class="banner {cur.best && cur.best !== cur.current && (cur.currentLoad ?? 0) >= 0.5 && cur.bestLoad < (cur.currentLoad ?? 0) * 0.7 ? 'warn' : 'ok'}">{cur.advice}</div>
        {/if}
        <p class="muted small">How busy each channel is here: every nearby network counts, stronger ones more. Your own router's other radios and mesh points aren't counted.</p>
        <div class="channels" role="img" aria-label="Channel crowding for {cur.bandGHz} GHz">
          {#each cur.channels as c}
            <div class="ch" title="Channel {c.channel}: {c.networks} network(s){c.dfs ? ' · DFS (radar-sharing)' : ''}{c.yours ? ' · your router' : ''}">
              <div class="bar-wrap">
                <div class="bar" class:yours={c.yours} class:best={c.channel === cur.best && cur.best !== cur.current} style="height:{Math.max(2, (c.load / maxLoad) * 100)}%"></div>
              </div>
              <small class:dfs={c.dfs}>{c.channel}</small>
            </div>
          {/each}
        </div>
        <p class="legend small muted"><span class="sw yours"></span> your router <span class="sw best"></span> suggested <span class="sw"></span> others{#if cur.bandGHz === 5} · <span class="dfs">underlined</span> = DFS (radar-sharing){/if}</p>
      {/if}
    </div>
  {/if}

  <div class="card section">
    <div class="row between">
      <h2>Nearby networks ({nearby.length})</h2>
      <label class="row small">Sort by
        <select bind:value={sortBy}><option value="signal">Signal</option><option value="channel">Channel</option><option value="name">Name</option></select>
      </label>
    </div>
    {#if !nearby.length}
      <p class="muted">{info.locationBlocked ? 'Hidden until Windows location access is on.' : 'None seen yet. Press "Scan now".'}</p>
    {:else}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Signal</th><th class="num">Channel</th><th class="num">Width</th><th>Standard</th><th>Security</th></tr></thead>
          <tbody>
            {#each nearby as n (n.bssid)}
              <tr class:mine={n.mine || (info.ssid && n.ssid === info.ssid)}>
                <td>{n.ssid || '(hidden)'}{#if n.mine}<span class="pill ok">connected</span>{:else if info.ssid && n.ssid === info.ssid}<span class="pill muted">your network</span>{/if}<br /><small class="muted mono">{n.bssid}</small></td>
                <td><span class="sig" aria-label="{bars(n.rssi)} of 4 bars">{#each [1, 2, 3, 4] as i}<i class:on={i <= bars(n.rssi)} style="height:{i * 3 + 2}px"></i>{/each}</span> {n.rssi} dBm</td>
                <td class="num">{n.channel}</td>
                <td class="num">{n.widthMHz} MHz</td>
                <td><small>{n.phy || '–'}</small></td>
                <td>{n.secured ? 'Secured' : 'Open'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <p class="muted small">
      {page.scanAt ? 'Last scan ' + ago(page.scanAt) + '. ' : ''}Windows also scans by itself every so often. Scanning can briefly add lag on some adapters, so Network Warden only scans when you press the button.
    </p>
  </div>
{/if}

<style>
  .head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
  .between { justify-content: space-between; align-items: center; }
  .small { font-size: 12px; }
  h3 { margin: 16px 0 6px; font-size: 14px; }
  .tips { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px; }
  .seg { display: flex; gap: 4px; }
  .seg button { padding: 4px 10px; }
  .seg button.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .channels { display: flex; gap: 3px; align-items: flex-end; height: 150px; margin: 10px 0 4px; overflow-x: auto; }
  .ch { display: flex; flex-direction: column; align-items: center; flex: 1 0 22px; height: 100%; }
  .bar-wrap { flex: 1; width: 100%; display: flex; align-items: flex-end; }
  .bar { width: 100%; background: var(--muted); opacity: 0.55; border-radius: 3px 3px 0 0; }
  .bar.yours { background: var(--accent); opacity: 1; }
  .bar.best { background: var(--ok, #2b8a3e); opacity: 1; }
  .ch small { font-size: 10px; margin-top: 2px; }
  .dfs { text-decoration: underline dotted; }
  .legend { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
  .sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; background: var(--muted); opacity: 0.55; }
  .sw.yours { background: var(--accent); opacity: 1; }
  .sw.best { background: var(--ok, #2b8a3e); opacity: 1; }
  .sig { display: inline-flex; gap: 2px; align-items: flex-end; vertical-align: middle; }
  .sig i { width: 4px; background: var(--line); border-radius: 1px; }
  .sig i.on { background: var(--accent); }
  tr.mine td { background: var(--accent-soft); }
</style>
