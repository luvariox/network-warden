<script lang="ts">
  import { live, toasts } from '../lib/state.svelte'
  import { get, post, type Device, type LanView } from '../lib/api'
  import { ago, bytes, dateTime } from '../lib/format'

  let { lan, routerOn, syslogOn, gateway }: { lan: LanView | null | undefined; routerOn: boolean; syslogOn: boolean; gateway: string } = $props()
  const s = $derived(live.state!)
  let filter = $state('')
  let onlineOnly = $state(false)
  let editing = $state<string | null>(null)
  let nameDraft = $state('')
  let dnsFor = $state<Device | null>(null)
  let dns = $state<{ t: number; name: string; qtype: string }[]>([])
  let testing = $state(false)

  const devices = $derived(
    (lan?.devices ?? []).filter(
      (d) => (!onlineOnly || d.online) && (!filter || [d.customName, d.name, d.vendor, d.ip, d.mac].join(' ').toLowerCase().includes(filter.toLowerCase())),
    ),
  )
  const unknownCount = $derived((lan?.devices ?? []).filter((d) => !d.known).length)
  const kindIcon: Record<string, string> = { router: '⌂', 'this-pc': '🖥', phone: '📱', tablet: '▭', computer: '💻', tv: '📺', printer: '🖨', iot: '◈' }

  function focusSelect(el: HTMLInputElement) {
    el.focus()
    el.select()
  }
  async function save(d: Device, body: Record<string, any>) {
    try {
      await post('/api/lan/device', { mac: d.mac, ...body })
      await live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  async function forget(d: Device) {
    if (!confirm(`Forget ${d.customName || d.name || d.mac}? If it connects again it shows up as new.`)) return
    try {
      await post('/api/lan/forget', { mac: d.mac })
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  async function scan() {
    try {
      await post('/api/lan/scan')
      toasts.show('Scanning the network (about 20 seconds)', 'info')
    } catch (e) {
      toasts.error(e)
    }
  }
  async function knownAll() {
    try {
      const r = await post('/api/lan/known-all')
      toasts.show(`${r.marked} devices marked as known`)
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  async function testRouter() {
    testing = true
    try {
      const st = await post('/api/router/test')
      st.ok ? toasts.show(`Connected to ${st.model || 'the router'}: ${st.clients} clients`) : toasts.show(st.error, 'error')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    } finally {
      testing = false
    }
  }
  async function showDNS(d: Device) {
    dnsFor = d
    dns = (await get('/api/lan/dns', { client: d.ip, limit: 300 }).catch(() => [])) ?? []
  }
</script>

<div class="row between">
  <h2 style="margin:0">Devices on this network</h2>
  <div class="row">
    <input placeholder="Search devices" bind:value={filter} />
    <label class="row"><input type="checkbox" bind:checked={onlineOnly} /> Online only</label>
    <button class="small" onclick={scan} disabled={lan?.scanning}>{lan?.scanning ? 'Scanning…' : 'Scan now'}</button>
  </div>
</div>
<p class="muted">
  {(lan?.devices ?? []).filter((d) => d.online).length} online · {(lan?.devices ?? []).length} seen
  {#if lan?.subnet}· {lan.subnet}{/if}
  {#if lan?.lastScan}· last scan {ago(lan.lastScan, s.now)}{/if}
  {#if unknownCount}· <b>{unknownCount} new</b> <button class="small ghost" onclick={knownAll}>Mark all as known</button>{/if}
</p>

{#if routerOn}
  <div class="banner {lan?.router?.ok ? 'ok' : lan?.router?.error ? 'warn' : 'info'}" style="margin-bottom:10px">
    <div style="flex:1">
      {#if lan?.router?.ok}
        <b>Router connected</b>: {lan.router.model} · {lan.router.clients} clients{lan.router.traffic ? ' · per-device traffic on' : ''}{syslogOn ? (lan.router.dns ? ' · DNS log arriving' : ' · waiting for DNS log') : ''}
        {#if lan.router.note}<br /><small>{lan.router.note}</small>{/if}
      {:else if lan?.router?.error}
        <b>Can't read the router:</b> {lan.router.error}
      {:else}
        Connecting to the router…
      {/if}
      {#if syslogOn}
        <details><summary><small>How to send DNS logs from OpenWrt</small></summary>
          <small>On the router (System → System → Logging): set "External system log server" to this PC's address and port <code>5514</code>, protocol UDP. In Network → DHCP and DNS, tick "Log queries". When Windows asks whether Network Warden may receive data on private networks, allow it. Lookups are kept 14 days by default (Settings → Data & privacy).</small>
        </details>
      {/if}
    </div>
    <button class="small" onclick={testRouter} disabled={testing}>{testing ? 'Testing…' : 'Test connection'}</button>
  </div>
{/if}

{#if !lan?.devices?.length}
  <p class="muted">{lan?.scanning ? 'Scanning…' : 'The first scan starts within a minute.'}</p>
{:else}
  <div class="table-wrap">
    <table>
      <thead><tr><th>Device</th><th>Address</th><th>Maker</th><th>Seen</th>{#if routerOn}<th>Wi-Fi</th><th class="num">Today</th>{/if}<th></th></tr></thead>
      <tbody>
        {#each devices as d (d.mac)}
          <tr class:offline={!d.online && !!lan?.lastScan}>
            <td>
              <span class="dot {d.online ? 'ok' : ''}"></span>
              <span class="kind" aria-hidden="true">{kindIcon[d.kind] ?? '•'}</span>
              {#if editing === d.mac}
                <input bind:value={nameDraft} use:focusSelect aria-label="Device name" placeholder="e.g. Mum's phone" onkeydown={(e) => { if (e.key === 'Enter') { save(d, { customName: nameDraft }); editing = null } if (e.key === 'Escape') editing = null }} />
                <button class="small" onclick={() => { save(d, { customName: nameDraft }); editing = null }}>Save</button>
              {:else}
                <b>{d.customName || d.name || (d.randomMac ? 'Phone or tablet (private address)' : 'Unknown device')}</b>
                <button class="small ghost" title="Rename" aria-label="Rename {d.customName || d.name || d.mac}" onclick={() => { editing = d.mac; nameDraft = d.customName || d.name || '' }}>✎</button>
              {/if}
              {#if !d.known}<span class="pill warn">new</span>{/if}
              {#if d.kind === 'router'}<span class="pill muted">router</span>{/if}
              {#if d.kind === 'this-pc'}<span class="pill info">this PC</span>{/if}
              <br /><small class="muted mono">{d.mac}</small>
            </td>
            <td class="mono">{d.ip}</td>
            <td>{d.vendor || (d.randomMac ? 'private address' : '–')}</td>
            <td>{d.online ? 'online' : !lan?.lastScan ? 'checking…' : ago(d.lastSeen, s.now)}<br /><small class="muted">since {dateTime(d.firstSeen)}</small></td>
            {#if routerOn}
              <td>{d.wifi ? `${d.band ?? ''} ${d.signal ? d.signal + ' dBm' : ''}` : d.source === 'router' || d.source === 'both' ? 'cable' : '–'}</td>
              <td class="num">{d.rxBytes || d.txBytes ? '↓' + bytes(d.rxBytes) + ' ↑' + bytes(d.txBytes) : '–'}</td>
            {/if}
            <td class="actions">
              {#if !d.known}<button class="small" onclick={() => save(d, { known: true })}>It's mine</button>{/if}
              {#if syslogOn}<button class="small ghost" onclick={() => showDNS(d)}>DNS</button>{/if}
              {#if d.kind !== 'router' && d.kind !== 'this-pc'}<button class="small ghost" onclick={() => forget(d)} title="Forget" aria-label="Forget {d.customName || d.name || d.mac}">✕</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

{#if dnsFor}
  <div class="card section">
    <div class="row between"><h3 style="margin:0">Sites looked up by {dnsFor.customName || dnsFor.name || dnsFor.ip} (last 24 h)</h3><button class="small" onclick={() => (dnsFor = null)}>Close</button></div>
    {#if !dns.length}
      <p class="muted">Nothing recorded yet. DNS logs arrive only when the router forwards them (see the instructions above).</p>
    {:else}
      <table>
        <tbody>
          {#each dns as q}<tr><td class="muted" style="width:120px">{dateTime(q.t)}</td><td class="mono">{q.name}</td><td class="muted">{q.qtype}</td></tr>{/each}
        </tbody>
      </table>
    {/if}
  </div>
{/if}

<style>
  tr.offline td { opacity: 0.6; }
  .kind { width: 18px; display: inline-block; text-align: center; }
  .actions { white-space: nowrap; text-align: right; }
  td input { width: 160px; }
</style>
