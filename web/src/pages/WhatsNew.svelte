<script lang="ts">
  import { get } from '../lib/api'
  import { toasts } from '../lib/state.svelte'
  import { inlineParts } from '../lib/format'

  interface Group { title: string; items: string[] }
  interface Version { version: string; date: string; groups: Group[] }
  let data = $state<{ current: string; versions: Version[] } | null>(null)
  get('/api/changelog')
    .then((r: any) => (data = r))
    .catch((e) => toasts.error(e))

  const tone: Record<string, string> = { New: 'ok', Fixed: 'info', Changed: 'warn' }
</script>

<h1>What's new</h1>
<p class="muted">What changed in each version, newest first.</p>

{#if !data}
  <div class="empty">Loading…</div>
{:else}
  {#each data.versions as v}
    <div class="card section">
      <div class="row between">
        <h2>Version {v.version}</h2>
        <div class="row">
          {#if v.version === data.current}<span class="pill info">You're on this version</span>{/if}
          <small class="muted">{v.date}</small>
        </div>
      </div>
      {#each v.groups as g}
        <h3><span class="pill {tone[g.title] ?? 'muted'}">{g.title}</span></h3>
        <ul>
          {#each g.items as item}
            <li>
              {#each inlineParts(item) as p}{#if p.bold}<b>{p.text}</b>{:else if p.code}<code>{p.text}</code>{:else}{p.text}{/if}{/each}
            </li>
          {/each}
        </ul>
      {/each}
    </div>
  {/each}
{/if}

<style>
  h3 { margin: 12px 0 4px; font-size: 14px; }
  ul { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 5px; }
  code { font-size: 12px; background: var(--panel-2); padding: 1px 4px; border-radius: 4px; }
</style>
