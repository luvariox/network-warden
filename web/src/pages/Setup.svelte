<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { get, post, type Preset } from '../lib/api'
  import { mb } from '../lib/format'
  import Toggle from '../components/Toggle.svelte'
  import LocationNotice from '../components/LocationNotice.svelte'

  const s = $derived(live.state)
  const steps = ['Welcome', 'Your connection', 'Your plan', 'Monitoring level', 'Alerts', 'Finish']
  let step = $state(0)
  let presets = $state<Preset[]>([])
  let preset = $state('balanced')
  let kind = $state('home')
  let netName = $state('')
  let planDown = $state<number | null>(null)
  let planUp = $state<number | null>(null)
  let notify = $state(true)
  let quiet = $state(false)
  let autostart = $state(true)
  let finishing = $state(false)

  get<{ presets: Preset[] }>('/api/presets').then((p) => (presets = p.presets)).catch(() => {})

  async function finish() {
    finishing = true
    try {
      await post('/api/preset', { id: preset })
      const c = await get('/api/config')
      c.setupDone = true
      c.notify.enabled = notify
      c.notify.quietHours = quiet
      c.startWithWindows = autostart
      if (planDown) c.speed.planDownMbps = planDown
      if (planUp) c.speed.planUpMbps = planUp
      await post('/api/config', c)
      if (s?.net.key) {
        const prefs = { ...$state.snapshot(s.netPrefs), kind, name: netName.trim() || undefined }
        await post('/api/network', { key: s.net.key, prefs })
      }
      await live.refresh()
      router.go('/', true)
    } catch (e) {
      toasts.error(e)
    } finally {
      finishing = false
    }
  }
  async function skip() {
    try {
      const c = await get('/api/config')
      c.setupDone = true
      await post('/api/config', c)
      await live.refresh()
      router.go('/', true)
    } catch (e) {
      toasts.error(e)
    }
  }
</script>

<div class="wrap">
  <div class="head row">
    <img src="/favicon.svg" alt="" width="34" height="34" />
    <h1 style="margin:0">Set up Network Warden</h1>
    <span class="spacer"></span>
    <button class="ghost small" onclick={skip}>Skip setup</button>
  </div>
  <ol class="steps">
    {#each steps as st, i}<li class:done={i < step} class:active={i === step}>{st}</li>{/each}
  </ol>

  <div class="card body">
    {#if step === 0}
      <h2>Know exactly what's wrong with your internet, and whose fault it is</h2>
      <p>Network Warden quietly checks your connection from this PC: your Wi-Fi and router, your ISP, international links, and the apps you use (Discord, WhatsApp, Telegram and more). When something breaks, it tells you in plain words where the problem is, and keeps evidence you can show your ISP.</p>
      <ul>
        <li>Everything stays on this PC. No account, no telemetry.</li>
        <li>Uses very little data: about 8 MB per hour on the recommended level.</li>
        <li>You can change every choice later in Settings.</li>
      </ul>
      <p class="muted">This takes about a minute.</p>
    {:else if step === 1}
      <h2>Your connection</h2>
      {#if s}
        <p>You're connected by <b>{s.adapter.kind || 'an unknown adapter'}</b>{s.net.isp ? ' through ' : ''}<b>{s.net.isp}</b>{s.net.countryName ? ' in ' + s.net.countryName : ''}.</p>
        <label class="field"><span>Name for this network</span><input placeholder={s.net.name || 'Home'} bind:value={netName} /></label>
        <label class="field" style="margin-top:10px"><span>What kind of network is this?</span>
          <select bind:value={kind}>
            <option value="home">Home</option>
            <option value="office">Office / work</option>
            <option value="public">Public (café, hotel)</option>
            <option value="other">Other</option>
          </select>
        </label>
        <p class="muted" style="margin-top:10px">Network Warden recognises networks by ISP and router, so home and office are kept apart automatically.</p>
        {#if s.checks.wifi.present && s.checks.wifi.locationBlocked}
          <LocationNotice />
        {/if}
      {:else}<p class="muted">Detecting…</p>{/if}
    {:else if step === 2}
      <h2>What speed do you pay for? <small class="muted">(optional)</small></h2>
      <p>If you enter it, speed tests and reports show what share of your plan you actually get. That's useful when complaining to your ISP. Leave it blank if you don't know.</p>
      <div class="row">
        <label class="field"><span>Download (Mbps)</span><input type="number" min="0" bind:value={planDown} placeholder="e.g. 100" /></label>
        <label class="field"><span>Upload (Mbps)</span><input type="number" min="0" bind:value={planUp} placeholder="e.g. 100" /></label>
      </div>
      <p class="muted" style="margin-top:10px">More details, such as the sharing ratio (like 1:8), speed inside your country, price and customer ID, can be added any time under <b>Network → Your internet plan</b>.</p>
      <p class="muted" style="margin-top:10px">Speed tests only run when you start them (or schedule them in Settings). Each one shows how much data it will use first.</p>
    {:else if step === 3}
      <h2>How closely should it watch?</h2>
      <p class="muted">Like game graphics settings. You can switch any time.</p>
      <div class="grid three">
        {#each presets as p}
          <label class="preset card" class:active={preset === p.id}>
            <input type="radio" name="preset" value={p.id} bind:group={preset} />
            <span class="row between"><b>{p.name}</b>{#if p.recommended}<span class="pill ok">★ Recommended</span>{/if}</span>
            <small class="muted">{p.description}</small>
            <small><b>~{mb(p.mbPerHour)}/hour</b> · {p.targets} servers</small>
          </label>
        {/each}
      </div>
    {:else if step === 4}
      <h2>How should it tell you about problems?</h2>
      <Toggle bind:checked={notify} label="Windows notifications" hint="A small pop-up when your internet, an app or a game server has a problem" />
      <Toggle bind:checked={quiet} label="Quiet at night (11:30 pm – 7:30 am)" hint="Full internet outages still notify" />
      <p class="muted" style="margin-top:10px">Want alerts on your phone (Telegram, Discord, ntfy or email)? Add them later in Settings → Alerts.</p>
    {:else if step === 5}
      <h2>All set</h2>
      <Toggle bind:checked={autostart} label="Start with Windows" hint="Recommended, so problems are recorded even when you're not looking" />
      <p style="margin-top:12px">Optional extras you can turn on later, per network, on the <b>Network</b> page:</p>
      <ul>
        <li><b>Network watch</b>: see which devices are on your network and get told when a new one joins.</li>
        <li><b>Router access</b>: per-device traffic and DNS lookups (OpenWrt; some TP-Link models).</li>
      </ul>
    {/if}
  </div>

  <div class="row nav">
    {#if step > 0}<button onclick={() => step--}>Back</button>{/if}
    <span class="spacer"></span>
    {#if step < steps.length - 1}
      <button class="primary" onclick={() => step++}>Next</button>
    {:else}
      <button class="primary" onclick={finish} disabled={finishing}>{finishing ? 'Saving…' : 'Start monitoring'}</button>
    {/if}
  </div>
</div>

<style>
  .wrap { max-width: 820px; margin: 40px auto; padding: 0 20px; }
  .head { gap: 12px; margin-bottom: 18px; }
  .steps { display: flex; gap: 6px; padding: 0; list-style: none; margin: 0 0 16px; flex-wrap: wrap; }
  .steps li { padding: 4px 12px; border-radius: 999px; background: var(--panel-2); color: var(--muted); font-size: 12.5px; }
  .steps li.active { background: var(--accent); color: #fff; }
  .steps li.done { background: var(--accent-soft); color: var(--accent); }
  .body { min-height: 320px; }
  .body ul { padding-left: 20px; }
  .nav { margin-top: 16px; }
  .preset { display: flex; flex-direction: column; gap: 6px; cursor: pointer; }
  .preset input { display: none; }
  .preset.active { border-color: var(--accent); background: var(--accent-soft); }
</style>
