<script lang="ts">
  import { live, toasts } from '../lib/state.svelte'
  import { get, post, type NetworkPrefs, type MTRSnap } from '../lib/api'
  import { ms, pct, mbps, levelClass } from '../lib/format'
  import Toggle from '../components/Toggle.svelte'
  import LocationNotice from '../components/LocationNotice.svelte'
  import Devices from '../components/Devices.svelte'

  const s = $derived(live.state!)
  const n = $derived(s.net)
  const wifi = $derived(s.checks.wifi)

  type NetRow = { key: string; name: string; isp: string; asn: string; country: string; ssid?: string; gatewayMac?: string; legacy?: boolean; prefs: NetworkPrefs; current: boolean }
  let nets = $state<NetRow[]>([])
  let prefs = $state<NetworkPrefs | null>(null)
  let prefsKey = ''
  let mtr = $state<MTRSnap[]>([])
  let saving = $state(false)

  async function loadNets() {
    try {
      nets = (await get<NetRow[]>('/api/networks')) ?? []
    } catch (e) {
      toasts.error(e)
    }
  }
  loadNets()
  get<MTRSnap[]>('/api/mtr').then((m) => (mtr = m ?? [])).catch(() => {})

  $effect(() => {
    if (s.net.key && s.net.key !== prefsKey) {
      prefsKey = s.net.key
      prefs = structuredClone($state.snapshot(s.netPrefs))
      if (prefs && !prefs.plan) prefs.plan = {}
      if (!prefs.router) prefs.router = { type: 'openwrt', address: '', username: '', insecureTLS: false, syslog: false }
      if (!prefs.router.type) prefs.router.type = 'openwrt'
    }
  })

  async function save() {
    if (!prefs) return
    saving = true
    try {
      await post('/api/network', { key: s.net.key, prefs })
      toasts.show('Saved settings for this network')
      await Promise.all([live.refresh(), loadNets()])
    } catch (e) {
      toasts.error(e)
    } finally {
      saving = false
    }
  }
  async function forget(k: string, name: string) {
    if (!confirm(`Forget "${name}"? Its settings and device list are removed. Measurements stay in your history.`)) return
    try {
      await post('/api/network/forget', { key: k })
      loadNets()
    } catch (e) {
      toasts.error(e)
    }
  }

  const checkRows = $derived([
    { label: 'NAT type', value: n.nat.checked ? n.nat.type : 'checking…', note: n.nat.detail, level: n.nat.type?.toLowerCase().includes('symmetric') ? 'warn' : 'ok' },
    { label: 'Carrier-grade NAT', value: n.nat.cgnat || '–', note: n.nat.cgnatNote, level: n.nat.cgnat === 'yes' ? 'warn' : 'ok' },
    { label: 'IPv6', value: n.ipv6 || '–', note: n.ipv6Note + (s.checks.ipv6Parity ? ' ' + s.checks.ipv6Parity : ''), level: n.ipv6 === 'broken' ? 'bad' : 'ok' },
    { label: 'Path MTU', value: n.mtu ? String(n.mtu) : '–', note: n.mtuNote, level: n.mtu && n.mtu < 1400 ? 'warn' : 'ok' },
    { label: 'DNS honesty', value: n.dnsHijack || '–', note: n.dnsHijackNote, level: n.dnsHijack === 'hijacked' ? 'warn' : 'ok' },
    { label: 'Encrypted DNS (DoH/DoT)', value: n.doh || '–', note: n.dohNote, level: n.doh === 'blocked' ? 'warn' : 'ok' },
    { label: 'Sign-in page (captive portal)', value: n.captive === 'portal' ? 'Sign-in required' : n.captive || '–', note: n.captiveNote ?? '', level: n.captive === 'portal' ? 'warn' : 'ok' },
    { label: 'Metered (Windows)', value: n.metered || '–', note: n.metered === 'fixed' || n.metered === 'variable' ? 'Scheduled speed tests are skipped on metered connections.' : '', level: 'ok' },
  ])
</script>

<h1>Network</h1>
<p class="muted">Networks are told apart by ISP and router, so home, office and phone hotspot each get their own history and settings.</p>

<div class="grid two">
  <div class="card">
    <h2>{n.name || 'Detecting…'}</h2>
    <table>
      <tbody>
        <tr><th>ISP</th><td>{n.isp || '–'} {#if n.asn}<small class="muted">AS{n.asn} {n.asName}</small>{/if}</td></tr>
        <tr><th>Country</th><td>{n.countryName || '–'} {#if n.glossary?.gatewayShort}<small class="muted">· international links are called "{n.glossary.gatewayShort}" ({n.glossary.gateway})</small>{/if}</td></tr>
        <tr><th>Public IP</th><td class="mono">{n.publicIp || '–'}</td></tr>
        {#if n.colo}<tr><th>Nearest Cloudflare</th><td>{n.colo} ({n.loc})</td></tr>{/if}
        <tr><th>Router</th><td class="mono">{s.adapter.gateway || '–'} {#if n.gatewayMac}<small class="muted">{n.gatewayMac}</small>{/if}</td></tr>
        {#if n.ispHop}<tr><th>ISP's first router</th><td class="mono">{n.ispHop}</td></tr>{/if}
        <tr><th>This PC</th><td>{s.adapter.description || s.adapter.name} {#if s.adapter.linkMbps}<small class="muted">· {mbps(s.adapter.linkMbps)} link</small>{/if}</td></tr>
        <tr><th>Addresses</th><td class="mono">{s.adapter.ipv4?.join(', ')}{#if s.adapter.ipv6Global?.length}<br /><small>{s.adapter.ipv6Global[0]}{s.adapter.ipv6Global.length > 1 ? ` (+${s.adapter.ipv6Global.length - 1})` : ''}</small>{/if}</td></tr>
        <tr><th>DNS servers</th><td class="mono">{s.adapter.dns?.join(', ') || '–'}</td></tr>
        <tr><th>Traffic now</th><td>↓ {mbps(s.adapter.rxMbps)} ↑ {mbps(s.adapter.txMbps)} {#if s.adapter.errPerMin}<span class="pill warn">{s.adapter.errPerMin} errors/min</span>{/if}</td></tr>
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Settings for this network</h2>
    {#if prefs}
      <div class="stack">
        <label class="field"><span>Name</span><input placeholder={n.autoName || n.name} bind:value={prefs.name} /></label>
        <label class="field"><span>What kind of network is this?</span>
          <select bind:value={prefs.kind}>
            <option value="home">Home</option>
            <option value="office">Office / work</option>
            <option value="public">Public (café, hotel, airport)</option>
            <option value="other">Other</option>
          </select>
        </label>
        <details class="plan" open={!!prefs.plan?.downMbps}>
          <summary><b>Your internet plan</b> <small class="muted">— optional, used in reports to compare what you pay for with what you get</small></summary>
          {#if prefs.plan}
            <p class="muted small">Fill in only what you know; leave the rest blank. Blank means "I don't know", and reports then show the measurements without pass or fail.</p>
            <div class="grid2">
              <label class="field"><span>Internet provider</span><input bind:value={prefs.plan.isp} placeholder={n.isp || 'e.g. your ISP'} /></label>
              <label class="field"><span>Package name</span><input bind:value={prefs.plan.name} placeholder="e.g. Home 100" /></label>
              <label class="field"><span>Download speed (Mbps)</span><input type="number" min="0" bind:value={prefs.plan.downMbps} placeholder="e.g. 80" /></label>
              <label class="field"><span>Upload speed (Mbps)</span><input type="number" min="0" bind:value={prefs.plan.upMbps} placeholder="often the same" /></label>
              <label class="field"><span>Sharing ratio (contention)</span>
                <span class="row nowrap">1 : <input type="number" min="0" max="1000" bind:value={prefs.plan.contention} placeholder="e.g. 8" style="width:90px" /></span>
                {#if prefs.plan.downMbps && prefs.plan.contention}<small class="muted">Guaranteed minimum: {(prefs.plan.downMbps / prefs.plan.contention).toFixed(1)} Mbps</small>{/if}
              </label>
              <label class="field"><span>Promised uptime (%)</span><input type="number" min="0" max="100" step="0.1" bind:value={prefs.plan.uptimePct} placeholder="e.g. 99.5" /></label>
              <label class="field"><span>Speed inside your country (Mbps)</span><input type="number" min="0" bind:value={prefs.plan.localMbps} placeholder="e.g. BDIX / local exchange" /></label>
              <label class="field"><span>Speed to caches (Mbps)</span><input type="number" min="0" bind:value={prefs.plan.cacheMbps} placeholder="YouTube, Facebook, game downloads" /></label>
              <label class="field"><span>IPv4 address</span>
                <select bind:value={prefs.plan.ipv4}><option value="">I don't know</option><option value="public">My own public address</option><option value="shared">Shared (CGNAT)</option></select>
              </label>
              <label class="field"><span>IPv6</span>
                <select bind:value={prefs.plan.ipv6}><option value="">I don't know</option><option value="static">Fixed (static) prefix</option><option value="dynamic">Can change (dynamic)</option><option value="none">No IPv6</option></select>
              </label>
              <label class="field"><span>Price per month</span>
                <span class="row nowrap"><input type="number" min="0" bind:value={prefs.plan.price} style="width:120px" /><input bind:value={prefs.plan.currency} placeholder="currency" style="width:90px" /></span>
              </label>
              <label class="field"><span>Customer ID</span><input bind:value={prefs.plan.customerId} autocomplete="off" placeholder="shown in reports for complaints" /></label>
              <label class="field"><span>ISP support email or phone</span><input bind:value={prefs.plan.support} placeholder="for the complaint message" /></label>
            </div>
            <small class="muted">This stays on this PC. Reports hide the customer ID in privacy mode.</small>
          {/if}
        </details>
        <Toggle bind:checked={prefs.watch} label="Network watch: see devices on this network" hint="Lists phones, TVs and computers on your network and alerts when new ones join. Off by default; only turn on for networks you manage." />
        <Toggle bind:checked={prefs.routerAccess} label="Router access" hint="Optional. Lets Network Warden read your router for per-device traffic and DNS lookups. Everything else works without it." />
        {#if prefs.routerAccess}
          <div class="router stack">
            <label class="field"><span>Router type</span>
              <select bind:value={prefs.router.type}>
                <option value="openwrt">OpenWrt (recommended, full support)</option>
                <option value="omada">TP-Link Omada controller (Open API)</option>
                <option value="tplink-archer">TP-Link Archer / Mercusys (experimental)</option>
                <option value="deco">TP-Link Deco (read-only, experimental)</option>
              </select>
            </label>
            <label class="field"><span>Router address</span><input placeholder={'https://' + (s.adapter.gateway || '192.168.1.1')} bind:value={prefs.router.address} /></label>
            <div class="row">
              <label class="field" style="flex:1"><span>{prefs.router.type === 'omada' ? 'Client ID' : 'Username'}</span><input autocomplete="off" bind:value={prefs.router.username} /></label>
              <label class="field" style="flex:1"><span>{prefs.router.type === 'omada' ? 'Client secret' : 'Password'}</span><input type="password" autocomplete="new-password" bind:value={prefs.router.password} /></label>
            </div>
            <small class="muted">Tip: create a separate read-only user on the router for Network Warden. The password is encrypted with your Windows account (DPAPI) and never leaves this PC.</small>
            <label class="row"><input type="checkbox" bind:checked={prefs.router.insecureTLS} /> Router uses a self-signed certificate</label>
            {#if prefs.router.type === 'openwrt'}
              <label class="row"><input type="checkbox" bind:checked={prefs.router.syslog} /> Receive DNS lookups from the router's log (shows which device looked up which site)</label>
            {/if}
          </div>
        {/if}
        <div class="row"><button class="primary" onclick={save} disabled={saving}>{saving ? 'Saving…' : 'Save'}</button></div>
      </div>
    {/if}
  </div>
</div>

{#if wifi.present}
  <div class="card section">
    <h2>Wi-Fi</h2>
    {#if wifi.locationBlocked}
      <LocationNotice />
    {:else if !wifi.connected}
      <p class="muted">Wi-Fi is not connected{s.adapter.kind === 'Ethernet' ? ' (you are using a cable).' : '.'}</p>
    {:else}
      <div class="grid four">
        <div class="kpi"><span class="label">Network</span><b>{wifi.ssid}</b><small class="muted mono">{wifi.bssid}</small></div>
        <div class="kpi"><span class="label">Signal</span><b>{wifi.signalPct}% <small class="muted">({wifi.rssi} dBm)</small></b></div>
        <div class="kpi"><span class="label">Band & channel</span><b>{wifi.bandGHz} GHz · ch {wifi.channel}</b><small class="muted">{wifi.phy}</small></div>
        <div class="kpi"><span class="label">Link speed</span><b>↓ {mbps(wifi.rxMbps)} ↑ {mbps(wifi.txMbps)}</b></div>
      </div>
      {#if s.checks.wifiCrowding}<div class="banner warn" style="margin-top:12px">{s.checks.wifiCrowding}</div>{/if}
    {/if}
  </div>
{/if}

<div class="card section">
  <h2>Connection checks</h2>
  <table>
    <tbody>
      {#each checkRows as r}
        <tr><td style="width:18px"><span class="dot {levelClass(r.level)}"></span></td><td style="width:220px"><b>{r.label}</b></td><td>{r.value}</td><td class="muted">{r.note}</td></tr>
      {/each}
    </tbody>
  </table>
</div>

{#if s.checks.thisPc?.length}
  <div class="card section">
    <h2>Is it this PC?</h2>
    {#each s.checks.thisPc as f}
      <div class="banner {levelClass(f.level)}" style="margin-bottom:8px"><div><b>{f.title}</b><br /><small>{f.detail}</small></div></div>
    {/each}
  </div>
{/if}

{#if mtr.length}
  <div class="card section">
    <h2>Route health (continuous)</h2>
    <p class="muted">Every router on the way to these servers is checked continuously. Loss that starts at one hop and continues to the end points at where the problem is.</p>
    {#each mtr as m}
      <h3 style="margin-top:12px">{m.name} <small class="muted">· {m.rounds} rounds · {m.verdict}</small></h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th class="num">#</th><th>Router</th><th>Network</th><th class="num">Loss</th><th class="num">Last</th><th class="num">Avg</th><th class="num">Worst</th></tr></thead>
          <tbody>
            {#each m.hops as h}
              <tr class:badhop={m.firstBadHop && h.ttl >= m.firstBadHop}>
                <td class="num">{h.ttl}</td><td class="mono">{h.ip || '*'}{#if h.host}<br /><small class="muted">{h.host}</small>{/if}</td><td>{h.asName || (h.asn ? 'AS' + h.asn : '')}</td>
                <td class="num">{h.ip ? pct(h.lossPct) : ''}</td><td class="num">{ms(h.last)}</td><td class="num">{ms(h.avg)}</td><td class="num">{ms(h.worst)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/each}
  </div>
{/if}

<div class="card section">
  {#if !s.netPrefs.watch}
    <h2>Devices on this network</h2>
    <p class="muted">Network watch is off for this network. Turn it on above to see which devices are connected and get alerts when new ones join.</p>
  {:else}
    <Devices lan={s.lan} routerOn={s.netPrefs.routerAccess} syslogOn={s.netPrefs.routerAccess && s.netPrefs.router?.syslog} gateway={s.adapter.gateway} />
  {/if}
</div>

{#if nets.length > 1}
  <div class="card section">
    <h2>Networks this PC has used</h2>
    <table>
      <thead><tr><th>Name</th><th>ISP</th><th>Kind</th><th></th></tr></thead>
      <tbody>
        {#each nets as row (row.key)}
          <tr>
            <td>{row.prefs?.name || row.name} {#if row.current}<span class="pill ok">current</span>{/if}{#if row.legacy}<span class="pill muted">from NetPulse</span>{/if}</td>
            <td>{row.isp || '–'}</td><td>{row.prefs?.kind || '–'}</td>
            <td style="text-align:right">{#if !row.current}<button class="small ghost" onclick={() => forget(row.key, row.name)}>Forget</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<style>
  th { width: 150px; }
  .plan { border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; }
  .plan summary { cursor: pointer; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 10px 14px; margin: 8px 0; }
  .nowrap { flex-wrap: nowrap; gap: 6px; align-items: center; }
  .small { font-size: 12px; }
  .router { border-left: 3px solid var(--accent-soft); padding-left: 12px; }
  tr.badhop td { background: var(--bad-soft); }
</style>
