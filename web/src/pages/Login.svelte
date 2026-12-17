<script lang="ts">
  import { live } from '../lib/state.svelte'
  import { post } from '../lib/api'
  let pw = $state('')
  let err = $state('')
  let busy = $state(false)

  async function login(e: Event) {
    e.preventDefault()
    busy = true
    err = ''
    try {
      await post('/api/login', { password: pw })
      live.needLogin = false
      await live.refresh()
    } catch (x: any) {
      err = x?.message || 'Sign-in failed'
    } finally {
      busy = false
    }
  }
</script>

<form class="card login" onsubmit={login}>
  <div class="row"><img src="/favicon.svg" alt="" width="30" height="30" /><h1 style="margin:0">Network Warden</h1></div>
  <p class="muted">This dashboard is protected with a password.</p>
  <!-- svelte-ignore a11y_autofocus -->
  <input type="password" autocomplete="current-password" placeholder="Password" bind:value={pw} autofocus />
  {#if err}<div class="banner bad">{err}</div>{/if}
  <button class="primary" type="submit" disabled={busy || !pw}>{busy ? 'Signing in…' : 'Sign in'}</button>
  <small class="muted">Forgot it? Open the Network Warden data folder, edit networkwarden.json and set "requirePassword" to false, then restart.</small>
</form>

<style>
  .login { max-width: 380px; margin: 12vh auto; display: flex; flex-direction: column; gap: 12px; }
</style>
