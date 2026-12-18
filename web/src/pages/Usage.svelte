<script lang="ts">
  // Data use per app and where it goes: inside your ISP (including the caches it
  // hosts), elsewhere in your country (local exchange), abroad, or your own network.
  import { get, type AppUsageView, type UsageClass } from '../lib/api'
    import { ago, bytes } from '../lib/format'
  import { toasts, router } from '../lib/state.svelte'

  let view = $state<AppUsageView | null>(null)
  let days = $state(1)
  let filter = $state('')
  let open = $state<string | null>(null)

  const classes: { id: UsageClass; label: string; hint: string }[] = [
    { id: 'isp', label: 'Your ISP & its caches', hint: "Servers inside your ISP's own network, including Google, Facebook or Netflix caches it hosts. Usually the fastest route; some plans count it separately." },
    { id: 'country', label: 'In your country', hint: 'Other networks in your country, usually reached through the local exchange (BDIX in Bangladesh). Often faster than international.' },
    { id: 'intl', label: 'International', hint: 'Servers abroad. This uses the international bandwidth of your plan.' },
    { id: 'lan', label: 'Your own network', hint: 'Other devices at home (router, printer, other PCs). This never leaves your network.' },
    { id: 'unknown', label: 'Not sorted yet', hint: "Traffic counted before the address lists for your ISP and country were downloaded, or from apps that closed before they could be named." },
  ]

  async function load() {
    try {
      view = await get<AppUsageView>('/api/usage/apps?days=' + days)
    } catch (e) {
      toasts.error(e)
    }
  }
  $effect(() => {
    days
    load()
    const t = setInterval(load, 15000)
    return () => clearInterval(t)
  })

  const total = $derived(Object.values(view?.totals ?? {}).reduce((a, b) => a + (b ?? 0), 0))
  const apps = $derived((view?.apps ?? []).filter((a) => !filter || (a.name + ' ' + a.app).toLowerCase().includes(filter.toLowerCase())))
  const maxDay = $derived(Math.max(1, ...(view?.days ?? []).map((d) => Object.values(d.byClass).reduce((a, b) => a + (b ?? 0), 0))))
  const shown = $derived(classes.filter((c) => (view?.totals[c.id] ?? 0) > 0))

  function share(part: number | undefined, whole: number) {
    return whole > 0 ? Math.round(((part ?? 0) / whole) * 100) : 0
  }
  function dayLabel(t: number) {
    return new Date(t).toLocaleDateString(undefined, { weekday: days <= 7 ? 'short' : undefined, day: 'numeric', month: 'short' })
  }
</script>

<h1>Data usage</h1>
<p class="muted">How much data each app on this PC uses, and where it goes. Counted on this PC only; nothing leaves it.</p>

{#if !view}
  <div class="card empty">Loading…</div>
{:else}
  {#if !view.available}
    <div class="banner warn">
      <div style="flex:1">
        {#if view.reason === 'helper-old'}
          Counting data per app needs the updated helper that comes with this version. Windows will ask for administrator approval once.
        {:else if view.reason === 'helper-stopped'}
          The helper service is installed but not running, so data use per app isn't being counted.
        {:else}
          Counting data per app needs the small helper service (Windows only lets administrators see network activity per app). Network Warden itself never runs as administrator.
        {/if}
      </div>
      <button class="small primary" onclick={() => router.go('/firewall')}>{view.reason === 'needs-helper' ? 'Install helper' : 'Open helper settings'}</button>
    </div>
  {:else if !view.enabled}
    <div class="banner info"><div style="flex:1">Counting data per app is turned off.</div><button class="small" onclick={() => router.go('/settings?tab=checks')}>Turn on in Settings</button></div>
  {/if}

  <div class="card section">
    <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
      <h2>Where your data goes</h2>
      <div class="seg" role="group" aria-label="Period">
        {#each [[1, 'Today'], [7, '7 days'], [30, '30 days']] as [d, l]}
          <button class:active={days === d} onclick={() => (days = d as number)}>{l}</button>
        {/each}
      </div>
    </div>
    {#if total === 0}
      <p class="muted">Nothing counted for this period yet.{view.available && view.enabled ? ' Counting has started; the first numbers show up within a minute.' : ''}</p>
    {:else}
      <div class="grid four">
        <div class="kpi"><span class="label">Total</span><span class="big">{bytes(total)}</span><small class="muted">{view.apps.length} apps</small></div>
        {#each shown as c}
          <div class="kpi" title={c.hint}><span class="label"><i class="dot {c.id}"></i>{c.label}</span><b>{bytes(view.totals[c.id])}</b><small class="muted">{share(view.totals[c.id], total)}%</small></div>
        {/each}
      </div>
      <div class="share big-stack" aria-label="Share by destination">
        {#each shown as c}<span class={c.id} style="width:{share(view.totals[c.id], total)}%" title="{c.label}: {bytes(view.totals[c.id])}"></span>{/each}
      </div>
      {#if days > 1 && view.days.length > 1}
        <div class="days" aria-label="Data per day">
          {#each view.days as d}
            {@const sum = Object.values(d.byClass).reduce((a, b) => a + (b ?? 0), 0)}
            <div class="day" title="{dayLabel(d.day)}: {bytes(sum)}">
              <div class="col" style="height:{Math.max(2, (sum / maxDay) * 100)}%">
                {#each shown as c}{#if d.byClass[c.id]}<span class={c.id} style="flex:{d.byClass[c.id]}"></span>{/if}{/each}
              </div>
              <small>{dayLabel(d.day)}</small>
            </div>
          {/each}
        </div>
      {/if}
      <details class="muted" style="margin-top:8px">
        <summary>What do these mean?</summary>
        <ul>{#each classes as c}<li><b>{c.label}:</b> {c.hint}</li>{/each}</ul>
        <p>Sorted on this PC using address lists for your ISP and your country, downloaded once a day from RIPEstat. No address you connect to is looked up online.{view.ranges ? ' In use: ' + view.ranges + '.' : ''}</p>
      </details>
    {/if}
  </div>

  {#if view.apps.length}
    <div class="card section">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
        <h2>Apps</h2>
        <input type="search" placeholder="Filter apps" bind:value={filter} style="max-width:220px" aria-label="Filter apps" />
      </div>
      <table class="usage">
        <thead><tr><th>App</th><th class="num">Download</th><th class="num">Upload</th><th style="width:30%">Where</th></tr></thead>
        <tbody>
          {#each apps as a (a.app)}
            {@const sum = a.rx + a.tx}
            <tr class="click" tabindex="0" aria-expanded={open === a.app} onclick={() => (open = open === a.app ? null : a.app)} onkeydown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), (open = open === a.app ? null : a.app))}>
              <td><b>{a.name}</b><br /><small class="muted path">{a.app}</small></td>
              <td class="num">{bytes(a.rx)}</td>
              <td class="num">{bytes(a.tx)}</td>
              <td><div class="share">{#each classes as c}{#if a.byClass[c.id]}<span class={c.id} style="width:{share(a.byClass[c.id], sum)}%" title="{c.label}: {bytes(a.byClass[c.id])}"></span>{/if}{/each}</div></td>
            </tr>
            {#if open === a.app}
              <tr class="detail"><td colspan="4">
                {#each classes as c}{#if a.byClass[c.id]}<span class="chip"><i class="dot {c.id}"></i>{c.label}: <b>{bytes(a.byClass[c.id])}</b> ({share(a.byClass[c.id], sum)}%)</span>{/if}{/each}
              </td></tr>
            {/if}
          {/each}
        </tbody>
      </table>
      {#if view.lastAt}<small class="muted">Updated {ago(view.lastAt)}. Counts arrive every 15 seconds.</small>{/if}
    </div>
  {/if}
{/if}

<style>
  .seg { display: inline-flex; border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden }
  .seg button { border: 0; border-radius: 0; background: transparent; padding: 4px 12px }
  .seg button.active { background: var(--accent-soft); color: var(--accent); font-weight: 600 }
  .share { display: flex; height: 10px; border-radius: 5px; overflow: hidden; background: var(--panel-2) }
  .big-stack { height: 16px; margin: 12px 0 4px }
  .isp { background: var(--ok) }
  .country { background: var(--info) }
  .intl { background: var(--warn) }
  .lan { background: var(--muted) }
  .unknown { background: var(--line) }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; vertical-align: middle }
  .days { display: flex; gap: 4px; align-items: stretch; height: 150px; margin-top: 14px }
  .day { flex: 1; display: flex; flex-direction: column; justify-content: flex-end; align-items: center; min-width: 0 }
  .col { width: 100%; max-width: 40px; display: flex; flex-direction: column-reverse; border-radius: 3px 3px 0 0; overflow: hidden }
  .col span { display: block; min-height: 1px }
  .day small { font-size: 10px; color: var(--muted); white-space: nowrap; overflow: hidden; max-width: 100% }
  .usage { width: 100% }
  .num { text-align: right; white-space: nowrap }
  .path { word-break: break-all }
  tr.click { cursor: pointer }
  tr.click:hover { background: var(--panel-2) }
  .chip { display: inline-block; margin: 2px 10px 2px 0 }
</style>
