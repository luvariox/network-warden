<script lang="ts">
  import { post } from '../lib/api'
  import { toasts } from '../lib/state.svelte'
  let { enabled, onchanged }: { enabled: boolean; onchanged: () => void } = $props()
  let pw = $state('')
  let pw2 = $state('')

  async function set(enable: boolean) {
    if (enable && pw !== pw2) return toasts.show('The two passwords are different', 'error')
    if (!enable && !confirm('Remove the dashboard password? Anyone using this PC can then open the dashboard.')) return
    try {
      await post('/api/password', { password: pw, enable })
      pw = pw2 = ''
      toasts.show(enable ? 'Password set' : 'Password removed')
      onchanged()
    } catch (e) {
      toasts.error(e)
    }
  }
</script>

<p class="muted">Ask for a password before showing the dashboard. Useful on shared PCs. {enabled ? 'A password is set.' : 'No password is set.'}</p>
<div class="row">
  <input type="password" autocomplete="new-password" placeholder={enabled ? 'New password' : 'Password'} bind:value={pw} />
  <input type="password" autocomplete="new-password" placeholder="Repeat password" bind:value={pw2} />
  <button class="primary" disabled={pw.length < 6} onclick={() => set(true)}>{enabled ? 'Change password' : 'Set password'}</button>
  {#if enabled}<button class="danger" onclick={() => set(false)}>Remove password</button>{/if}
</div>
