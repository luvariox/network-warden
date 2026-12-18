<script lang="ts">
  import { live, toasts } from '../lib/state.svelte'
  import { get, post, del, qs, type EventT, type TraceResult } from '../lib/api'
  import { dur, levelClass, levelLabel, toLocalInput, fromLocalInput, layerNames } from '../lib/format'
  import TraceView from '../components/TraceView.svelte'

  const s = $derived(live.state!)
  let from = $state(toLocalInput(Date.now() - 7 * 86400e3))
  let to = $state(toLocalInput(Date.now() + 60e3))
  let dayFrom = $state('')
  let dayTo = $state('')
  let problems = $state(false)
  let layers = $state<string[]>([])
  let q = $state('')
  let events = $state<EventT[]>([])
  let loading = $state(false)
  let open = $state<number | null>(null)
  let noteText = $state('')
  let freeNote = $state('')

  const params = $derived({ from: fromLocalInput(from), to: fromLocalInput(to), dayFrom, dayTo, problems, layers, q, limit: 1000 })

  async function load() {
    loading = true
    try {
      events = await get<EventT[]>('/api/events', params)
    } catch (e) {
      toasts.error(e)
    } finally {
      loading = false
    }
  }
  let timer: ReturnType<typeof setTimeout>
  $effect(() => {
    void JSON.stringify(params)
    clearTimeout(timer)
    timer = setTimeout(load, 250)
  })

  // group events by day for the timeline
  const byDay = $derived.by(() => {
    const m = new Map<string, EventT[]>()
    for (const e of events) {
      const d = new Date(e.t).toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric' })
      if (!m.has(d)) m.set(d, [])
      m.get(d)!.push(e)
    }
    return [...m.entries()]
  })

  async function addNote(e: EventT | null) {
    const text = (e ? noteText : freeNote).trim()
    if (!text) return
    try {
      await post('/api/notes', { eventId: e?.id, t: e ? e.t : Date.now(), text })
      noteText = ''
      freeNote = ''
      toasts.show('Note saved')
      load()
    } catch (err) {
      toasts.error(err)
    }
  }
  async function removeNote(id: number) {
    try {
      await del('/api/notes', { id })
      load()
    } catch (err) {
      toasts.error(err)
    }
  }
  function quick(h: number) {
    from = toLocalInput(Date.now() - h * 3600e3)
    to = toLocalInput(Date.now() + 60e3)
  }
  const layerOpts = ['link', 'lan', 'isp', 'dns', 'edge', 'region', 'app', 'game', 'device', 'security']
</script>

<div class="row between">
  <div>
    <h1>Timeline</h1>
    <p class="muted">Everything Network Warden noticed. Add notes ("called the ISP", "router restarted") so your reports tell the full story.</p>
  </div>
  <a class="btn" href={'/api/export/events.csv' + qs(params)}>Export CSV</a>
</div>

<div class="card">
  <div class="row">
    <label class="field"><span>From</span><input type="datetime-local" bind:value={from} /></label>
    <label class="field"><span>To</span><input type="datetime-local" bind:value={to} /></label>
    <label class="field"><span>Only between (each day)</span>
      <span class="row"><input type="time" bind:value={dayFrom} /> – <input type="time" bind:value={dayTo} /></span>
    </label>
    <label class="field"><span>Search</span><input placeholder="e.g. Discord, outage" bind:value={q} /></label>
  </div>
  <div class="row" style="margin-top:10px">
    <button class="small" onclick={() => quick(24)}>24 h</button>
    <button class="small" onclick={() => quick(24 * 7)}>7 days</button>
    <button class="small" onclick={() => quick(24 * 30)}>30 days</button>
    <span class="muted">|</span>
    <label class="row"><input type="checkbox" bind:checked={problems} /> Problems only</label>
    <span class="muted">|</span>
    {#each layerOpts as l}
      <label class="row small-label"><input type="checkbox" checked={layers.includes(l)} onchange={() => (layers = layers.includes(l) ? layers.filter((x) => x !== l) : [...layers, l])} />{layerNames[l]}</label>
    {/each}
    {#if layers.length}<button class="small ghost" onclick={() => (layers = [])}>All areas</button>{/if}
  </div>
</div>

<div class="card section">
  <div class="row">
    <input style="flex:1" placeholder="Add a note for right now, e.g. 'ISP technician visited'" bind:value={freeNote} onkeydown={(e) => e.key === 'Enter' && addNote(null)} />
    <button onclick={() => addNote(null)} disabled={!freeNote.trim()}>Add note</button>
  </div>
</div>

<div class="section">
  {#if loading && !events.length}<div class="empty">Loading…</div>{/if}
  {#if !loading && !events.length}<div class="card empty">No events match these filters.</div>{/if}
  {#each byDay as [day, evs]}
    <h3 class="day">{day} <small class="muted">· {evs.length} events</small></h3>
    <div class="card timeline">
      {#each evs as e (e.id)}
        <div class="ev" class:open={open === e.id}>
          <button class="ghost head" onclick={() => (open = open === e.id ? null : e.id)}>
            <span class="time mono">{new Date(e.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
            <span class="dot {levelClass(e.level)}"></span>
            <span class="title">{e.title}</span>
            {#if e.durMs}<span class="pill muted">{dur(e.durMs)}</span>{/if}
            {#if e.layer}<span class="pill muted">{layerNames[e.layer] ?? e.layer}</span>{/if}
            {#if e.notes?.length}<span class="pill info">✎ {e.notes.length}</span>{/if}
          </button>
          {#if open === e.id || e.notes?.length}
            <div class="body">
              {#if open === e.id && e.detail}<p>{e.detail}</p>{/if}
              {#if open === e.id && e.data?.servers?.length}
                <details open>
                  <summary>Servers tested when it started</summary>
                  <div class="scroll">
                    <table class="tech">
                      <thead><tr><th>Server</th><th>Address</th><th>Protocol / port</th><th>Result</th><th>Lost</th><th>Reply time</th></tr></thead>
                      <tbody>
                        {#each e.data.servers as sv}
                          <tr>
                            <td>{sv.name}</td>
                            <td class="mono">{sv.ip || 'not resolved'}{#if sv.host}<br /><small class="muted">{sv.host}</small>{/if}</td>
                            <td>{sv.proto}{sv.port ? ' ' + sv.port : ''}</td>
                            <td>{sv.status}{#if sv.detail}<br /><small class="muted">{sv.detail}</small>{/if}</td>
                            <td>{Math.round(sv.loss)}%</td>
                            <td>{sv.ms ? Math.round(sv.ms) + ' ms' : '–'}{#if sv.normalMs}<br /><small class="muted">normally {Math.round(sv.normalMs)} ms</small>{/if}</td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  </div>
                </details>
              {/if}
              {#if open === e.id && e.data?.hops}
                <details><summary>Route at that moment</summary><TraceView trace={e.data as TraceResult} /></details>
              {/if}
              {#each e.notes ?? [] as n}
                <div class="note row"><span>✎ {n.text}</span><span class="spacer"></span><button class="small ghost" onclick={() => removeNote(n.id)} title="Delete note">✕</button></div>
              {/each}
              {#if open === e.id}
                <div class="row" style="margin-top:6px">
                  <input style="flex:1" placeholder="Add a note to this event" bind:value={noteText} onkeydown={(ev) => ev.key === 'Enter' && addNote(e)} />
                  <button class="small" onclick={() => addNote(e)} disabled={!noteText.trim()}>Save note</button>
                </div>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/each}
</div>

<style>
  .small-label { font-size: 12.5px; gap: 4px; }
  .tech { font-size: 12.5px; margin-top: 4px; }
  .scroll { overflow-x: auto; }
  .day { margin: 18px 0 8px; }
  .timeline { padding: 4px 0; }
  .ev { border-bottom: 1px solid var(--line); }
  .ev:last-child { border-bottom: 0; }
  .head { width: 100%; text-align: left; padding: 8px 14px; border-radius: 0; justify-content: flex-start; gap: 10px; white-space: normal; }
  .time { color: var(--muted); width: 96px; flex: none; white-space: nowrap; }
  .title { flex: 1; }
  .body { padding: 0 14px 10px 130px; }
  .note { background: var(--info-soft); border-radius: 6px; padding: 4px 10px; margin-top: 4px; }
  @media (max-width: 760px) { .body { padding-left: 14px; } }
</style>
