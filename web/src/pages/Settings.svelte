<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { get, post, type Preset } from '../lib/api'
  import { mb } from '../lib/format'
  import Toggle from '../components/Toggle.svelte'
  import AlertChannels from '../components/AlertChannels.svelte'
  import PasswordBox from '../components/PasswordBox.svelte'
  import SearchBox from '../components/SearchBox.svelte'

  const tabs = [
    { id: 'monitoring', label: 'Monitoring level' },
    { id: 'servers', label: 'Servers' },
    { id: 'checks', label: 'Checks' },
    { id: 'apps', label: 'Apps' },
    { id: 'alerts', label: 'Alerts' },
    { id: 'speed', label: 'Speed test' },
    { id: 'data', label: 'Data & privacy' },
    { id: 'general', label: 'General' },
  ]
  let tab = $state(router.query.get('tab') || 'monitoring')
  // follow the address, so search can switch tabs while this page is open
  $effect(() => {
    const t = router.query.get('tab')
    if (t && t !== tab) tab = t
  })
  function setTab(t: string) {
    tab = t
    router.go('/settings?tab=' + t, true)
  }

  let c = $state<any>(null)
  let original = ''
  let cat = $state<any>(null)
  let presets = $state<{ presets: Preset[]; current: string; currentMBPerHour: number } | null>(null)
  let saving = $state(false)
  const dirty = $derived(c !== null && JSON.stringify(c) !== original)

  async function load() {
    try {
      const [cfg, catalogue, pr] = await Promise.all([get('/api/config'), get('/api/catalogue'), get('/api/presets')])
      c = cfg
      original = JSON.stringify(cfg)
      cat = catalogue
      presets = pr
    } catch (e) {
      toasts.error(e)
    }
  }
  load()

  async function save() {
    saving = true
    try {
      c = await post('/api/config', c)
      original = JSON.stringify(c)
      toasts.show('Settings saved')
      const pr = await get('/api/presets')
      presets = pr
      live.refresh()
    } catch (e) {
      toasts.error(e)
    } finally {
      saving = false
    }
  }
  function discard() {
    c = JSON.parse(original)
  }
  async function choosePreset(id: string) {
    if (dirty && !confirm('You have unsaved changes. Switching level discards them. Continue?')) return
    try {
      await post('/api/preset', { id })
      toasts.show('Monitoring level changed')
      await load()
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
  async function restoreDefaults(section: string) {
    if (!confirm('Restore the recommended settings for this section?')) return
    const d = await get('/api/defaults')
    if (section === 'checks') c.checks = d.checks
    if (section === 'alerts') c.notify = { ...d.notify, channels: c.notify.channels }
    if (section === 'speed') c.speed = d.speed
    if (section === 'thresholds') c.thresholds = d.thresholds
    if (section === 'data') c.retention = d.retention
    toasts.show('Restored. Press Save to keep.', 'info')
  }

  // ----- servers -----
  let newT = $state({ name: '', group: 'services', method: 'icmp', host: '', port: 443 })
  let serverFilter = $state('')
  function addTarget() {
    if (!newT.name.trim() || !newT.host.trim()) return toasts.show('Give the server a name and address', 'error')
    const id = 'my-' + newT.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 30) + '-' + Math.random().toString(36).slice(2, 5)
    c.targets.push({ id, name: newT.name.trim(), group: newT.group, method: newT.method, host: newT.host.trim(), port: ['tcp', 'http', 'udp'].includes(newT.method) ? Number(newT.port) : undefined, enabled: true })
    newT = { name: '', group: newT.group, method: newT.method, host: '', port: 443 }
  }
  function removeTarget(id: string) {
    c.targets = c.targets.filter((t: any) => t.id !== id)
  }
  function unhide(id: string) {
    c.hiddenAuto = (c.hiddenAuto ?? []).filter((x: string) => x !== id)
  }

  const appCats: Record<string, string> = { chat: 'Chat & calls', voice: 'Voice', video: 'Video & streaming', work: 'Work', social: 'Social', games: 'Games', ai: 'AI' }

  function periodic(key: string, label: string, hint: string) {
    return { key, label, hint }
  }
  const periodicChecks = [
    periodic('publicIP', 'Public IP & ISP', 'Notices when your ISP or public address changes'),
    periodic('captive', 'Sign-in page detection', 'Hotel, café and office login pages'),
    periodic('dnsHijack', 'DNS honesty', 'Detects ISPs that redirect mistyped addresses to ad pages'),
    periodic('doh', 'Encrypted DNS (DoH/DoT)', 'Checks whether private DNS is blocked'),
    periodic('ipv6', 'IPv6', 'Checks whether IPv6 works as well as IPv4'),
    periodic('nat', 'NAT type', 'Important for games and calls'),
    periodic('mtu', 'Packet size (MTU)', 'Finds the cause of "some sites never load"'),
    periodic('apps', 'App checks', 'Discord, WhatsApp, Telegram and other apps'),
    periodic('statusPages', 'Service status pages', 'Tells you when it is the app\'s own outage'),
    periodic('traceroute', 'Scheduled traceroutes', 'Records the route your traffic takes'),
  ]
</script>

<div class="row between">
  <h1>Settings</h1>
  <div class="settings-search"><SearchBox settingsOnly /></div>
</div>

<div class="tabs" role="tablist">
  {#each tabs as t}
    <button role="tab" class:active={tab === t.id} aria-selected={tab === t.id} onclick={() => setTab(t.id)}>{t.label}</button>
  {/each}
</div>

{#if !c || !cat}
  <div class="empty">Loading…</div>
{:else if tab === 'monitoring'}
  <p class="muted">Like graphics settings in a game: higher levels check more servers more often and use a bit more data.</p>
  {#if presets}
    <div class="grid three">
      {#each presets.presets as p}
        <button class="preset card" class:active={presets.current === p.id} onclick={() => choosePreset(p.id)}>
          <div class="row between">
            <b>{p.name}</b>
            {#if p.recommended}<span class="pill ok">★ Recommended</span>{/if}
            {#if presets.current === p.id}<span class="pill info">Current</span>{/if}
          </div>
          <small class="muted">{p.description}</small>
          <small><b>~{mb(p.mbPerHour)}/hour</b> · {p.targets} servers · {p.apps} apps</small>
        </button>
      {/each}
      {#if presets.current === 'custom'}
        <div class="preset card active"><b>Custom</b><small class="muted">You changed settings by hand. Pick a level to start over.</small><small><b>~{mb(presets.currentMBPerHour)}/hour</b></small></div>
      {/if}
    </div>
  {/if}
  <div class="card section">
    <Toggle bind:checked={c.autoBoost} label="Auto-boost when something goes wrong" hint="Temporarily switches to High for 15 minutes during a problem, so you get detailed evidence. Goes back by itself." />
  </div>
  <div class="card section">
    <div class="row between"><h2>How often each group is checked</h2></div>
    <table>
      <thead><tr><th>Group</th><th>On</th><th class="num">Every (seconds)</th></tr></thead>
      <tbody>
        {#each c.groups as g}
          <tr><td>{g.name}</td><td><input type="checkbox" bind:checked={g.enabled} /></td><td class="num"><input type="number" min="1" max="3600" step="1" bind:value={g.intervalSec} /></td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="card section">
    <div class="row between"><h2>When to call something a problem</h2><button class="small ghost" onclick={() => restoreDefaults('thresholds')}>Recommended</button></div>
    <div class="grid four">
      <label class="field"><span>Loss = degraded (%)</span><input type="number" step="0.5" bind:value={c.thresholds.lossWarn} /></label>
      <label class="field"><span>Loss = bad (%)</span><input type="number" step="0.5" bind:value={c.thresholds.lossBad} /></label>
      <label class="field"><span>Jitter = degraded (ms)</span><input type="number" bind:value={c.thresholds.jitterWarn} /></label>
      <label class="field"><span>Jitter = bad (ms)</span><input type="number" bind:value={c.thresholds.jitterBad} /></label>
      <label class="field"><span>Slow = normal × </span><input type="number" step="0.1" bind:value={c.thresholds.latFactorWarn} /></label>
      <label class="field"><span>… plus (ms)</span><input type="number" bind:value={c.thresholds.latAddWarnMs} /></label>
      <label class="field"><span>Must last (seconds)</span><input type="number" bind:value={c.thresholds.persistSec} /></label>
      <label class="field"><span>Clear after (seconds)</span><input type="number" bind:value={c.thresholds.clearSec} /></label>
    </div>
  </div>
{:else if tab === 'servers'}
  <div class="card">
    <h2>Add a server</h2>
    <div class="row">
      <input placeholder="Name, e.g. Office VPN" bind:value={newT.name} />
      <select bind:value={newT.group}>{#each c.groups as g}<option value={g.id}>{g.name}</option>{/each}</select>
      <select bind:value={newT.method}>
        <option value="icmp">Ping</option><option value="tcp">TCP port</option><option value="http">Web page (HTTPS)</option><option value="dns">DNS server</option><option value="udp">UDP (STUN)</option>
      </select>
      <input placeholder={newT.method === 'http' ? 'https://example.com/' : 'host name or IP'} bind:value={newT.host} />
      {#if ['tcp', 'udp'].includes(newT.method)}<input type="number" bind:value={newT.port} />{/if}
      <button class="primary" onclick={addTarget}>Add</button>
    </div>
  </div>
  <div class="card section">
    <div class="row between">
      <h2>All servers ({c.targets.filter((t: any) => t.enabled).length} on)</h2>
      <input placeholder="Search" bind:value={serverFilter} />
    </div>
    <p class="muted">Changing these switches your level to Custom. Servers marked "auto" are found for your network and country automatically.</p>
    {#each c.groups as g}
      {@const ts = c.targets.filter((t: any) => t.group === g.id && (!serverFilter || (t.name + t.host).toLowerCase().includes(serverFilter.toLowerCase())))}
      {#if ts.length}
        <h3 class="grp">{g.name}</h3>
        <table>
          <tbody>
            {#each ts as t (t.id)}
              <tr>
                <td style="width:30px"><input type="checkbox" bind:checked={t.enabled} aria-label="Check {t.name}" /></td>
                <td>{t.name} {#if t.pinned}<span class="pill muted">kept</span>{/if}{#if !t.tier && !t.pinned}<span class="pill info">yours</span>{/if}</td>
                <td class="mono muted">{t.method}{t.port ? ':' + t.port : ''} {t.host}</td>
                <td class="muted">{t.tier ? ['', 'all levels', 'Low+', 'High+', 'Hardcore'][t.tier] : ''}</td>
                <td style="text-align:right">{#if !t.tier}<button class="small ghost" onclick={() => removeTarget(t.id)}>Remove</button>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    {/each}
  </div>
  {#if c.hiddenAuto?.length}
    <div class="card section">
      <h2>Automatic servers you removed</h2>
      {#each c.hiddenAuto as id}<div class="row"><span class="mono">{id}</span><button class="small" onclick={() => unhide(id)}>Bring back</button></div>{/each}
    </div>
  {/if}
{:else if tab === 'checks'}
  <div class="card">
    <div class="row between"><h2>Automatic servers</h2><button class="small ghost" onclick={() => restoreDefaults('checks')}>Recommended</button></div>
    <Toggle bind:checked={c.checks.autoGateway} label="Your router" hint="Always recommended: separates Wi-Fi/router problems from ISP problems" />
    <Toggle bind:checked={c.checks.autoIspHop} label="Your ISP's first router" hint="Found by traceroute" />
    <Toggle bind:checked={c.checks.autoSystemDns} label="Your DNS servers" />
    <Toggle bind:checked={c.checks.countryTargets} label="Servers in your country" hint="Finds your country, its main ISPs, international gateways and local speed-test servers" />
    <label class="field" style="max-width:320px;margin-top:8px"><span>Country</span>
      <select bind:value={c.countryOverride}>
        <option value="">Detect automatically</option>
        {#each cat.countries as k}<option value={k.code}>{k.name}</option>{/each}
      </select>
    </label>
    <Toggle bind:checked={c.checks.steamUpdate} label="Game relay servers (Steam)" hint="Downloads Valve's list of game servers once a day" />
  </div>
  <div class="card section">
    <h2>Connection checks</h2>
    <Toggle bind:checked={c.checks.adapter} label="This PC's network adapter" hint="Cable unplugged, link speed, errors" />
    <Toggle bind:checked={c.checks.wifi} label="Wi-Fi signal, band and roaming" />
    <Toggle bind:checked={c.checks.thisPc} label="&quot;Is it this PC?&quot; checks" hint="VPNs, proxies, power saving on the network adapter, other apps hogging bandwidth" />
    <Toggle bind:checked={c.checks.routerBrand} label="Name networks after the router's brand" hint="Shows your network as e.g. “Dot Internet · Cudy router”. The router's brand comes from the public list of device makers, downloaded once a month from wireshark.org; nothing about your router is sent." />
    <Toggle bind:checked={c.checks.appUsage} label="Data use per app" hint="Counts how much each app downloads and uploads, and whether it goes to your ISP, your country or abroad. Needs the helper service. Downloads address lists for your ISP and country once a day (RIPEstat)." />
    {#each periodicChecks as pc}
      <Toggle bind:checked={c.checks[pc.key].enabled} label={pc.label} hint={pc.hint}>
        {#if c.checks[pc.key].enabled}
          <span class="row every"><small class="muted">every</small><input type="number" min="1" bind:value={c.checks[pc.key].intervalMin} /><small class="muted">minutes</small></span>
        {/if}
      </Toggle>
    {/each}
    <Toggle bind:checked={c.checks.traceOnIssue} label="Traceroute during problems" hint="Captures the route at the moment something goes wrong (great evidence for your ISP)" />
    <Toggle bind:checked={c.checks.mtr} label="Continuous route health" hint="Checks every router on the way to a few servers">
      {#if c.checks.mtr}<span class="row every"><small class="muted">every</small><input type="number" min="1" bind:value={c.checks.mtrIntervalSec} /><small class="muted">seconds</small></span>{/if}
    </Toggle>
  </div>
{:else if tab === 'apps'}
  <p class="muted">Turn on the apps you use. Each is checked the way the app connects: messages, media, calls, voice.</p>
  {#each Object.entries(appCats) as [catId, catName]}
    {@const list = cat.apps.filter((a: any) => a.category === catId)}
    {#if list.length}
      <div class="card section">
        <h2>{catName}</h2>
        {#each list as a}
          <Toggle checked={!!c.apps[a.id]} onchange={(v) => (c.apps[a.id] = v)} label={a.name} hint={a.checks.map((x: any) => x.name).join(' · ')} />
        {/each}
      </div>
    {/if}
  {/each}
{:else if tab === 'alerts'}
  <div class="card">
    <div class="row between"><h2>Windows notifications</h2><button class="small ghost" onclick={() => restoreDefaults('alerts')}>Recommended</button></div>
    <Toggle bind:checked={c.notify.enabled} label="Show Windows notifications" />
    <Toggle bind:checked={c.notify.onRecovery} label="Also tell me when things recover" />
    <Toggle bind:checked={c.notify.quietHours} label="Quiet hours" hint="No notifications at night, except full internet outages">
      {#if c.notify.quietHours}<span class="row every"><input type="time" bind:value={c.notify.quietStart} /> to <input type="time" bind:value={c.notify.quietEnd} /></span>{/if}
    </Toggle>
    <label class="field" style="max-width:260px;margin-top:8px"><span>Don't repeat the same alert within (minutes)</span><input type="number" min="0" bind:value={c.notify.cooldownMin} /></label>
    <h3 style="margin-top:14px">Notify me about</h3>
    <div class="row cats">
      {#each cat.alertCategories as ac}
        <label class="row"><input type="checkbox" bind:checked={c.notify.categories[ac.ID]} />{ac.Label}</label>
      {/each}
    </div>
  </div>
  <div class="card section">
    <h2>Phone & other alerts</h2>
    <AlertChannels bind:channels={c.notify.channels} categories={cat.alertCategories} />
    <hr />
    <Toggle bind:checked={c.notify.weeklySummary} label="Weekly summary" hint="Every Monday morning: uptime, outages and speed for the past week, sent to your alert channels" />
  </div>
{:else if tab === 'speed'}
  <div class="card">
    <div class="row between"><h2>Speed test</h2><button class="small ghost" onclick={() => restoreDefaults('speed')}>Recommended</button></div>
    <div class="grid three">
      <label class="field"><span>Your plan: download (Mbps)</span><input type="number" min="0" bind:value={c.speed.planDownMbps} /></label>
      <label class="field"><span>Your plan: upload (Mbps)</span><input type="number" min="0" bind:value={c.speed.planUpMbps} /></label>
      <label class="field"><span>Default test</span>
        <select bind:value={c.speed.mode}><option value="quick">Quick</option><option value="standard">Standard</option><option value="full">Full</option></select>
      </label>
    </div>
    <Toggle bind:checked={c.speed.scheduled} label="Run tests automatically" hint="Off by default. Useful as evidence: regular tests show how speed changes during the day.">
      {#if c.speed.scheduled}<span class="row every"><small class="muted">every</small><input type="number" min="1" bind:value={c.speed.intervalHours} /><small class="muted">hours</small></span>{/if}
    </Toggle>
    <Toggle bind:checked={c.speed.skipOnMetered} label="Skip automatic tests on metered connections" hint="For example a phone hotspot" />
    <div class="row" style="margin-top:8px">
      <label class="field"><span>Data limit per test</span>
        <select bind:value={c.speed.maxTestMB}>
          <option value={0}>Automatic (Quick 400 MB · Standard 800 MB · Full: no limit, 1.2 GB on metered connections)</option>
          <option value={100}>100 MB</option><option value={250}>250 MB</option><option value={500}>500 MB</option>
          <option value={1000}>1 GB</option><option value={2000}>2 GB</option><option value={-1}>No limit</option>
        </select>
      </label>
      <label class="field" style="max-width:300px"><span>Monthly limit for speed tests (MB, 0 = no limit)</span><input type="number" min="0" step="500" bind:value={c.speed.monthlyCapMB} /></label>
    </div>
    <small class="muted">On fast connections a measurement is shortened once its share of the limit is used. Speeds stay about right, but loss and stability under load need a few seconds, so shortened measurements don't judge them. The data a test will use is shown before it starts.</small>
    <Toggle bind:checked={c.speed.allowMLab} label="Also use M-Lab (NDT7) servers">
      <small class="muted warn-text">Privacy: M-Lab publishes every test, including your public IP address, as open research data.</small>
    </Toggle>
    <details style="margin-top:10px"><summary>Advanced</summary>
      <div class="row" style="margin-top:8px">
        <label class="field"><span>Parallel connections (0 = auto)</span><input type="number" min="0" max="32" bind:value={c.speed.streams} /></label>
        <label class="field"><span>Seconds per measurement (0 = auto)</span><input type="number" min="0" max="30" bind:value={c.speed.phaseSec} /></label>
      </div>
    </details>
  </div>
{:else if tab === 'data'}
  <div class="card">
    <div class="row between"><h2>How long to keep data</h2><button class="small ghost" onclick={() => restoreDefaults('data')}>Recommended</button></div>
    <div class="grid four">
      <label class="field"><span>Minute detail (days)</span><input type="number" min="1" bind:value={c.retention.minuteDays} /></label>
      <label class="field"><span>Hourly summaries (days)</span><input type="number" min="7" bind:value={c.retention.hourDays} /></label>
      <label class="field"><span>Events (days)</span><input type="number" min="7" bind:value={c.retention.eventDays} /></label>
      <label class="field"><span>Router DNS logs (days)</span><input type="number" min="1" bind:value={c.retention.dnsDays} /></label>
    </div>
    <small class="muted">Everything is stored only on this PC, in one file: networkwarden.db. Database size now: {live.state?.dbMB ?? '–'} MB.</small>
    <Toggle bind:checked={c.dailyCsv} label="Also write a daily CSV file" hint="One spreadsheet per day in the data folder, easy to open in Excel" />
    <div class="row" style="margin-top:8px"><button onclick={() => post('/api/open', { what: 'data' })}>Open data folder</button></div>
  </div>
  <div class="card section">
    <h2>Privacy</h2>
    <Toggle bind:checked={c.privacy.hideIps} label="Hide IP addresses on the dashboard" hint="Handy for screenshots and screen sharing" />
    <Toggle bind:checked={c.privacy.hideNetworkNames} label="Hide network names in reports by default" />
    <Toggle bind:checked={c.outsideChecks} label="Check failing servers from outside" hint="When a server has failed for 15 minutes, ask Globalping's public test points (in your country and abroad) whether they can reach it, so you know if it's your network or the server. A few times a day at most. Only the server's name is sent." />
    <Toggle bind:checked={c.updateCheck} label="Check for new versions once a day" hint="Asks GitHub whether a newer version exists. Nothing about you or your network is sent." />
    <Toggle bind:checked={c.metrics} label="Prometheus /metrics endpoint" hint="For Grafana users. Off unless you need it." />
    <p class="muted" style="margin-top:8px">See <a href="/about" onclick={(e) => { e.preventDefault(); router.go('/about') }}>About & privacy</a> for every service Network Warden contacts.</p>
  </div>
{:else if tab === 'general'}
  <div class="card">
    <h2>Startup</h2>
    <Toggle bind:checked={c.startWithWindows} label="Start with Windows" hint="Runs quietly in the tray" />
    <Toggle bind:checked={c.openDashboardOnStart} label="Open the dashboard when Network Warden starts" />
    <label class="field" style="max-width:200px;margin-top:8px"><span>Dashboard port</span><input type="number" min="1024" max="65535" bind:value={c.dashboardPort} /></label>
    <small class="muted">Takes effect after restarting Network Warden.</small>
  </div>
  <div class="card section">
    <h2>Dashboard password</h2>
    <PasswordBox enabled={c.dashboard.requirePassword} onchanged={load} />
    {#if c.dashboard.requirePassword}
      <Toggle bind:checked={c.dashboard.allowLan} label="Allow opening the dashboard from other devices on this network" hint="Requires the password. Restart Network Warden after changing." />
    {/if}
  </div>
  <div class="card section">
    <h2>Setup</h2>
    <button onclick={() => router.go('/setup')}>Run the setup wizard again</button>
  </div>
{/if}

{#if dirty}
  <div class="floating row">
    <span>Unsaved changes</span>
    <button onclick={discard}>Discard</button>
    <button class="primary" onclick={save} disabled={saving}>{saving ? 'Saving…' : 'Save'}</button>
  </div>
{/if}

<style>
  .preset { text-align: left; display: flex; flex-direction: column; gap: 6px; align-items: stretch; white-space: normal; cursor: pointer; }
  .preset.active { border-color: var(--accent); background: var(--accent-soft); }
  .grp { margin: 16px 0 4px; }
  .every { margin-top: 6px; gap: 6px; }
  .every input[type='number'] { width: 70px; }
  .cats { gap: 14px; font-size: 13px; }
  .cats label { gap: 5px; }
  .warn-text { color: var(--warn); }
  .floating { position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); background: var(--panel); border: 1px solid var(--accent); padding: 10px 16px; border-radius: 12px; box-shadow: 0 6px 24px rgba(0, 0, 0, 0.18); z-index: 50; }
  td input[type='number'] { width: 80px; }
  .settings-search { width: min(380px, 100%); }
</style>
