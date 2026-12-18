<script lang="ts">
  import { live, router } from '../lib/state.svelte'
  import { search, reveal, staticEntries, type SearchEntry } from '../lib/search'

  // settingsOnly: the box on the Settings page. Otherwise it searches everything.
  let { settingsOnly = false, onclose, autofocus = false }: { settingsOnly?: boolean; onclose?: () => void; autofocus?: boolean } = $props()

  let q = $state('')
  let sel = $state(0)
  let input: HTMLInputElement

  // live things: servers, apps and devices by name
  const dynamic = $derived.by((): SearchEntry[] => {
    if (settingsOnly) return []
    const s = live.state
    if (!s) return []
    const out: SearchEntry[] = []
    for (const t of s.targets ?? []) out.push({ kind: 'server', title: t.name, where: 'Server · ' + t.group, path: '/servers', find: t.name, keywords: t.host })
    for (const a of s.apps ?? []) out.push({ kind: 'app', title: a.name, where: 'App · ' + a.category, path: '/apps', find: a.name })
    for (const d of s.lan?.devices ?? []) {
      const name = d.customName || d.name || d.vendor || d.ip
      out.push({ kind: 'device', title: name, where: 'Device on this network', path: '/network', find: name, keywords: [d.ip, d.vendor, d.mac, ...(d.hostnames ?? [])].join(' ') })
    }
    return out
  })
  const entries = $derived(settingsOnly ? staticEntries.filter((x) => x.kind === 'setting') : [...staticEntries, ...dynamic])
  const results = $derived(search(entries, q, settingsOnly ? 8 : 12))
  $effect(() => {
    q // reset the highlight when the text changes
    sel = 0
  })
  $effect(() => {
    if (autofocus) input?.focus()
  })

  function open(r: SearchEntry) {
    q = ''
    onclose?.()
    const same = router.path + location.search === r.path
    if (!same) router.go(r.path)
    reveal(r.find)
  }
  function key(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') {
      sel = Math.min(sel + 1, results.length - 1)
      e.preventDefault()
    } else if (e.key === 'ArrowUp') {
      sel = Math.max(sel - 1, 0)
      e.preventDefault()
    } else if (e.key === 'Enter' && results[sel]) {
      open(results[sel])
      e.preventDefault()
    } else if (e.key === 'Escape') {
      if (q) q = ''
      else onclose?.()
      e.preventDefault()
    }
  }
  const icons: Record<string, string> = { page: '▤', setting: '⚙', server: '≡', app: '▣', device: '⌂', action: '→' }
</script>

<div class="sb">
  <input
    bind:this={input}
    bind:value={q}
    onkeydown={key}
    type="search"
    role="combobox"
    aria-expanded={results.length > 0}
    aria-controls="sb-results"
    aria-label={settingsOnly ? 'Search settings' : 'Search Network Warden'}
    placeholder={settingsOnly ? 'Search settings… (e.g. discord, quiet hours, startup)' : 'Search pages, settings, servers, apps, devices…'}
    autocomplete="off"
  />
  {#if q.trim()}
    <ul id="sb-results" role="listbox" class="card">
      {#each results as r, i}
        <li role="option" aria-selected={i === sel}>
          <button class:sel={i === sel} onmouseenter={() => (sel = i)} onclick={() => open(r)}>
            <span class="ic" aria-hidden="true">{icons[r.kind]}</span>
            <span class="tx"><b>{r.title}</b><small class="muted">{r.where}</small></span>
          </button>
        </li>
      {:else}
        <li class="none muted">Nothing found for "{q}". Try another word.</li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .sb { position: relative; }
  input { width: 100%; }
  ul { position: absolute; left: 0; right: 0; top: calc(100% + 4px); z-index: 60; list-style: none; margin: 0; padding: 4px; max-height: 60vh; overflow-y: auto; box-shadow: var(--shadow); }
  li button { width: 100%; display: flex; gap: 10px; align-items: center; text-align: left; background: none; border: 0; padding: 7px 8px; border-radius: 6px; color: var(--text); cursor: pointer; }
  li button.sel { background: var(--accent-soft); }
  .tx { display: flex; flex-direction: column; min-width: 0; }
  .tx b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ic { width: 18px; text-align: center; opacity: 0.7; }
  .none { padding: 8px 10px; }
</style>
