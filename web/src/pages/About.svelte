<script lang="ts">
  import { live, router, toasts } from '../lib/state.svelte'
  import { get, post } from '../lib/api'
  import { mb } from '../lib/format'

  const s = $derived(live.state!)
  let about = $state<{ version: string; dataDir: string; services: { name: string; why: string; sees: string }[] } | null>(null)
  get('/api/about').then((a) => (about = a)).catch((e) => toasts.error(e))

  async function checkUpdate() {
    try {
      const u = await post('/api/update/check')
      toasts.show(u?.available ? `Version ${u.latest} is available` : 'You have the latest version', 'info')
      live.refresh()
    } catch (e) {
      toasts.error(e)
    }
  }
</script>

<h1>About & privacy</h1>

<div class="grid two">
  <div class="card">
    <h2>Network Warden {s.version}</h2>
    <p>Free and open source (MIT licence). Windows 10 22H2 or newer.</p>
    <table>
      <tbody>
        <tr><th>Data folder</th><td class="mono">{about?.dataDir ?? '…'}</td></tr>
        <tr><th>Database</th><td>{s.dbMB} MB {#if s.droppedWrites}<span class="pill warn">{s.droppedWrites} writes dropped</span>{/if}</td></tr>
        <tr><th>Memory</th><td>{s.memMB} MB</td></tr>
        <tr><th>Data used by monitoring</th><td>{mb(s.usage.todayMB)} today · {mb(s.usage.monthMB)} this month</td></tr>
      </tbody>
    </table>
    <div class="row" style="margin-top:12px">
      <button onclick={checkUpdate}>Check for updates</button>
      <a class="btn" href="https://github.com/luvariox/network-warden" target="_blank" rel="noopener">Project page</a>
      <a class="btn" href="/feedback" onclick={(e) => { e.preventDefault(); router.go('/feedback') }}>Report a problem or send feedback</a>
    </div>
  </div>
  <div class="card">
    <h2>Your privacy</h2>
    <ul>
      <li>All measurements, events, notes and device lists are stored <b>only on this PC</b>.</li>
      <li>No account, no analytics, no telemetry. The only automatic contact with the developer's side is an optional daily version check on GitHub.</li>
      <li>Secrets (alert tokens, router passwords) are encrypted with your Windows account.</li>
      <li>Network Warden never intercepts other devices' traffic. Device lists come from your PC's own network table and, if you allow it, your router.</li>
      <li>It does not read your Windows location. Location access is only needed because Windows treats Wi-Fi names as location data.</li>
    </ul>
  </div>
</div>

<div class="card section">
  <h2>Services Network Warden contacts</h2>
  <p class="muted">To measure your connection it has to talk to servers on the internet. Each of these sees your public IP address, like any website you visit.</p>
  <table>
    <thead><tr><th>Service</th><th>Why</th><th>What they see</th></tr></thead>
    <tbody>
      {#each about?.services ?? [] as sv}
        <tr><td><b>{sv.name}</b></td><td>{sv.why}</td><td class="muted">{sv.sees}</td></tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  th { width: 170px; }
  ul { padding-left: 18px; margin: 0; }
  li { margin: 4px 0; }
</style>
