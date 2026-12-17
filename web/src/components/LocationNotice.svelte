<script lang="ts">
  import { post } from '../lib/api'
  import { toasts } from '../lib/state.svelte'
  let { compact = false }: { compact?: boolean } = $props()

  async function open() {
    try {
      await post('/api/open', { what: 'location' })
      toasts.show('Opened Windows location settings. Turn on "Location services" and "Let desktop apps access your location", then come back.', 'info')
    } catch (e) {
      toasts.error(e)
    }
  }
</script>

<div class="banner warn">
  <div style="flex:1">
    <b>Windows location access is off, so some Wi-Fi details are hidden</b>
    {#if !compact}
      <p style="margin:6px 0 4px">Windows treats Wi-Fi names as location data. Without it, Network Warden can't see:</p>
      <ul>
        <li><b>Your Wi-Fi name</b>: networks are named after the router's hardware ID instead (for example "router C59E").</li>
        <li><b>Signal strength</b>: no "weak Wi-Fi" warnings.</li>
        <li><b>Channel and band</b> (2.4 / 5 / 6 GHz): no "crowded channel" warnings.</li>
        <li><b>Which access point you're on</b>: no roaming or mesh hand-off events.</li>
      </ul>
      <small class="muted">Network Warden never uses or stores your physical location. Everything else keeps working.</small>
    {/if}
  </div>
  <button class="primary" onclick={open}>Open location settings</button>
</div>

<style>
  ul { margin: 0 0 6px; padding-left: 20px; }
  li { margin: 2px 0; }
</style>
