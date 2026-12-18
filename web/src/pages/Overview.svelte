<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { post } from '../lib/api'
  import { ms, pct, mbps, mb, ago, dateTime, dur, levelClass, levelLabel, layerNames } from '../lib/format'
  import LocationNotice from '../components/LocationNotice.svelte'

  const s = $derived(live.state!)
  const layers = $derived(s.diag.layers.filter((l) => l.count > 0))
  const problemApps = $derived((s.apps ?? []).filter((a) => a.status !== 'ok'))
  const okApps = $derived((s.apps ?? []).filter((a) => a.status === 'ok').length)
  const wifi = $derived(s.checks.wifi)

  async function boost() {
    try {
      await post('/api/boost')
      toasts.show('Checking more often for the next 15 minutes')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  function go(e: MouseEvent, p: string) {
    e.preventDefault()
    router.go(p)
  }
</script>

<div class="hero card {levelClass(s.paused ? 'off' : s.diag.level)}">
  <div class="row between">
    <div style="flex:1;min-width:280px">
      <div class="row">
        <span class="pill {levelClass(s.diag.level)}">{s.paused ? 'Paused' : levelLabel(s.diag.level)}</span>
        {#if s.diag.boosted}<span class="pill info">Checking more often</span>{/if}
        {#if s.diag.where && s.diag.where !== 'none'}<span class="pill muted">Where: {s.diag.where}</span>{/if}
      </div>
      <h1 style="margin-top:10px">{s.paused ? 'Monitoring is paused' : s.diag.headline}</h1>
      {#if s.diag.detail}<p class="muted">{s.diag.detail}</p>{/if}
      {#if s.diag.also?.length}
        <ul class="also">
          {#each s.diag.also as a}<li>{a}</li>{/each}
        </ul>
      {/if}
    </div>
    <div class="row">
      <button onclick={boost} title="Check everything every second or two for 15 minutes">Check more often</button>
      <a class="btn" href="/reports" onclick={(e) => go(e, '/reports')}>Make a report</a>
    </div>
  </div>
</div>

{#if s.update?.available}
  <div class="banner info section">
    <div style="flex:1"><b>Network Warden {s.update.latest} is available.</b> You're on {s.version}.</div>
    <a class="btn" href={s.update.url} target="_blank" rel="noopener">See what's new</a>
    <a class="btn primary" href="/about" onclick={(e) => go(e, '/about')}>Install it</a>
  </div>
{/if}

{#if wifi.present && wifi.locationBlocked}
  <div class="section"><LocationNotice compact /></div>
{/if}

{#if s.net.captive === 'portal'}
  <div class="banner warn section"><b>This network wants you to sign in</b> (hotel/café/office login page). Open any website in your browser to finish signing in.</div>
{/if}

{#if s.activeIssues?.length}
  <div class="card section">
    <h2>Happening now</h2>
    {#each s.activeIssues as i}
      <div class="row issue">
        <span class="dot {levelClass(i.level)}"></span>
        <span style="flex:1">{i.title}</span>
        <small class="muted">for {dur(s.now - i.since)}</small>
      </div>
    {/each}
  </div>
{/if}

<div class="section">
  <h2>Where the connection stands, from your PC outwards</h2>
  <div class="grid four">
    <div class="card layer">
      <div class="row"><span class="dot {levelClass(s.diag.link.level)}"></span><b>{s.diag.link.name}</b></div>
      <small class="muted">{s.diag.link.summary}</small>
    </div>
    {#each layers as l}
      <div class="card layer">
        <div class="row"><span class="dot {levelClass(l.level)}"></span><b>{l.name}</b></div>
        <div class="row nums">
          <span>{ms(l.avg)}</span>
          {#if l.loss > 0}<span class="bad-text">{pct(l.loss, 1)} loss</span>{/if}
        </div>
        <small class="muted">{l.summary}</small>
      </div>
    {/each}
  </div>
</div>

<div class="grid two section">
  <div class="card">
    <div class="row between"><h2>Apps</h2><a href="/apps" onclick={(e) => go(e, '/apps')}>All apps →</a></div>
    {#if !s.apps?.length}
      <p class="muted">App checks start shortly after launch.</p>
    {:else if !problemApps.length}
      <p><span class="pill ok">All {okApps} apps work</span></p>
    {:else}
      {#each problemApps as a}
        <div class="row issue">
          <span class="pill {levelClass(a.status)}">{levelLabel(a.status)}</span>
          <span style="flex:1"><b>{a.headline}</b><br /><small class="muted">{a.detail}</small></span>
        </div>
      {/each}
      <small class="muted">{okApps} other apps work normally.</small>
    {/if}
  </div>

  <div class="card">
    <h2>This network</h2>
    <table>
      <tbody>
        <tr><th>Name</th><td>{s.net.name || '…'} {#if s.netPrefs.kind}<span class="pill muted">{s.netPrefs.kind}</span>{/if}</td></tr>
        <tr><th>ISP</th><td>{s.net.isp || '…'} {#if s.net.asn}<small class="muted">AS{s.net.asn}</small>{/if}</td></tr>
        {#if s.net.countryName}<tr><th>Country</th><td>{s.net.countryName}</td></tr>{/if}
        <tr><th>Connection</th><td>
          {s.adapter.kind || '–'}
          {#if wifi.connected && wifi.ssid}· {wifi.ssid} · {wifi.signalPct}% · {wifi.bandGHz} GHz ch {wifi.channel}{/if}
          {#if s.adapter.linkMbps}· link {mbps(s.adapter.linkMbps)}{/if}
          {#if s.adapter.vpn}<span class="pill warn">VPN</span>{/if}
        </td></tr>
        <tr><th>Public IP</th><td class="mono">{s.net.publicIp || '…'}</td></tr>
        {#if s.net.nat.checked}<tr><th>NAT</th><td>{s.net.nat.type}</td></tr>{/if}
        <tr><th>IPv6</th><td>{s.net.ipv6 || '…'}</td></tr>
      </tbody>
    </table>
    <a href="/network" onclick={(e) => go(e, '/network')}>Network details & settings →</a>
  </div>
</div>

<div class="grid two section">
  <div class="card">
    <div class="row between"><h2>Recent events</h2><a href="/events" onclick={(e) => go(e, '/events')}>Timeline →</a></div>
    {#each s.events.slice(0, 8) as e}
      <div class="row issue">
        <span class="dot {levelClass(e.level)}"></span>
        <span style="flex:1">{e.title}{#if e.durMs}<small class="muted"> · lasted {dur(e.durMs)}</small>{/if}</span>
        <small class="muted">{dateTime(e.t)}</small>
      </div>
    {:else}
      <p class="muted">Nothing yet.</p>
    {/each}
  </div>

  <div class="card">
    <div class="row between"><h2>Speed & data use</h2><a href="/speed" onclick={(e) => go(e, '/speed')}>Speed test →</a></div>
    {#if s.speed.last && !s.speed.last.error}
      <div class="grid three">
        <div class="kpi"><span class="label">Download</span><span class="big">{mbps(s.speed.last.downMbps)}</span></div>
        <div class="kpi"><span class="label">Upload</span><span class="big">{mbps(s.speed.last.upMbps)}</span></div>
        <div class="kpi"><span class="label">Under load</span><span class="big">{s.speed.last.grade || '–'}</span></div>
      </div>
      <small class="muted">Tested {ago(s.speed.last.at, s.now)}</small>
    {:else}
      <p class="muted">No speed test yet.</p>
    {/if}
    <hr />
    <div class="row">
      <span>Monitoring uses about <b>{mb(s.usage.estimateMBPerHour)}/hour</b></span>
      <small class="muted">· today {mb(s.usage.todayMB)} · this month {mb(s.usage.monthMB)}</small>
    </div>
  </div>
</div>

<style>
  .hero { border-left: 5px solid var(--muted); }
  .hero.ok { border-left-color: var(--ok); }
  .hero.warn { border-left-color: var(--warn); }
  .hero.bad { border-left-color: var(--bad); }
  .also { margin: 4px 0 0; padding-left: 18px; color: var(--muted); }
  .layer { padding: 12px 14px; display: flex; flex-direction: column; gap: 4px; }
  .layer + .layer { margin-top: 0; }
  .nums { font-variant-numeric: tabular-nums; font-size: 15px; }
  .bad-text { color: var(--bad); }
  .issue { padding: 6px 0; border-bottom: 1px solid var(--line); align-items: flex-start; }
  .issue:last-of-type { border-bottom: 0; }
  .issue .dot { margin-top: 6px; }
  th { width: 110px; }
</style>
