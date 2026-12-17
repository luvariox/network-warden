<script lang="ts">
  import { post, type Channel } from '../lib/api'
  import { toasts } from '../lib/state.svelte'

  let { channels = $bindable([]), categories }: { channels: Channel[]; categories: { ID: string; Label: string }[] } = $props()

  const kinds = [
    { id: 'telegram', name: 'Telegram', help: 'Message @BotFather in Telegram, send /newbot, and paste the token here. Then send any message to your new bot and use the button to find your chat ID.' },
    { id: 'discord', name: 'Discord', help: 'In a Discord channel: Edit channel → Integrations → Webhooks → New webhook → Copy URL.' },
    { id: 'ntfy', name: 'ntfy (phone push)', help: 'Install the ntfy app, subscribe to a hard-to-guess topic name, and type the same name here.' },
    { id: 'email', name: 'Email', help: 'Use your mail provider\'s SMTP settings. For Gmail/Outlook, create an "app password" instead of using your real password.' },
    { id: 'webhook', name: 'Webhook (advanced)', help: 'Network Warden POSTs JSON {title, body, level, category, network, at} to this URL.' },
  ]
  const levels = [
    { id: 'bad', label: 'Serious problems' },
    { id: 'warn', label: 'Smaller problems' },
    { id: 'ok', label: 'Recoveries' },
    { id: 'info', label: 'Info' },
  ]
  let testing = $state('')

  function add(kind: string) {
    channels = [
      ...channels,
      { id: Math.random().toString(36).slice(2, 10), kind, name: kinds.find((k) => k.id === kind)!.name, enabled: true, levels: ['bad', 'ok'], categories: [], server: kind === 'ntfy' ? 'https://ntfy.sh' : undefined, smtpPort: kind === 'email' ? 587 : undefined },
    ]
  }
  function remove(i: number) {
    if (confirm(`Remove "${channels[i].name}"?`)) channels = channels.filter((_, j) => j !== i)
  }
  async function test(c: Channel) {
    testing = c.id
    try {
      await post('/api/alerts/test', c)
      toasts.show('Test message sent to ' + c.name + '. Check your phone.')
    } catch (e) {
      toasts.error(e)
    } finally {
      testing = ''
    }
  }
  function toggleIn(list: string[], v: string) {
    return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
  }
</script>

{#each channels as c, i (c.id)}
  <div class="ch card">
    <div class="row between">
      <div class="row">
        <label class="switch"><input type="checkbox" bind:checked={c.enabled} /><span></span></label>
        <input class="name" bind:value={c.name} aria-label="Channel name" />
        <span class="pill muted">{kinds.find((k) => k.id === c.kind)?.name}</span>
      </div>
      <div class="row">
        <button class="small" onclick={() => test(c)} disabled={testing === c.id}>{testing === c.id ? 'Sending…' : 'Send test'}</button>
        <button class="small ghost" onclick={() => remove(i)}>Remove</button>
      </div>
    </div>
    <small class="muted">{kinds.find((k) => k.id === c.kind)?.help}</small>
    <div class="grid two fields">
      {#if c.kind === 'telegram'}
        <label class="field"><span>Bot token</span><input type="password" autocomplete="off" bind:value={c.botToken} /></label>
        <label class="field"><span>Chat ID</span><input bind:value={c.chatId} placeholder="e.g. 123456789" /></label>
      {:else if c.kind === 'discord' || c.kind === 'webhook'}
        <label class="field"><span>Webhook URL</span><input type="password" autocomplete="off" bind:value={c.url} placeholder="https://…" /></label>
      {:else if c.kind === 'ntfy'}
        <label class="field"><span>Server</span><input bind:value={c.server} /></label>
        <label class="field"><span>Topic</span><input bind:value={c.topic} /></label>
        <label class="field"><span>Access token (optional)</span><input type="password" autocomplete="off" bind:value={c.token} /></label>
      {:else if c.kind === 'email'}
        <label class="field"><span>SMTP server</span><input bind:value={c.smtpHost} placeholder="smtp.gmail.com" /></label>
        <label class="field"><span>Port</span><input type="number" bind:value={c.smtpPort} /></label>
        <label class="field"><span>Username</span><input autocomplete="off" bind:value={c.username} /></label>
        <label class="field"><span>Password / app password</span><input type="password" autocomplete="new-password" bind:value={c.password} /></label>
        <label class="field"><span>From</span><input bind:value={c.from} /></label>
        <label class="field"><span>To</span><input bind:value={c.to} /></label>
      {/if}
    </div>
    <div class="row opts">
      <small class="muted">Send:</small>
      {#each levels as l}
        <label class="row"><input type="checkbox" checked={c.levels.includes(l.id)} onchange={() => (c.levels = toggleIn(c.levels, l.id))} />{l.label}</label>
      {/each}
    </div>
    <details>
      <summary><small>Topics ({c.categories.length ? c.categories.length + ' chosen' : 'all'})</small></summary>
      <div class="row opts">
        {#each categories as cat}
          <label class="row"><input type="checkbox" checked={c.categories.includes(cat.ID)} onchange={() => (c.categories = toggleIn(c.categories, cat.ID))} />{cat.Label}</label>
        {/each}
      </div>
      <small class="muted">None ticked = everything.</small>
    </details>
  </div>
{/each}

<div class="row" style="margin-top:12px">
  <small class="muted">Add:</small>
  {#each kinds as k}<button class="small" onclick={() => add(k.id)}>+ {k.name}</button>{/each}
</div>
<small class="muted">Secrets are encrypted with your Windows account. Alerts that happen while the internet is down are queued and sent as soon as it's back.</small>

<style>
  .ch { padding: 12px 14px; margin-top: 10px; }
  .name { font-weight: 600; width: 200px; }
  .fields { margin-top: 8px; gap: 10px; }
  .opts { font-size: 13px; margin-top: 8px; gap: 12px; }
  .opts label { gap: 4px; }
</style>
