<script lang="ts">
  import { get } from '../lib/api'
  import { toasts } from '../lib/state.svelte'
  import { feedbackURL, feedbackText, type FeedbackKind } from '../lib/feedback'

  const kinds: { id: FeedbackKind; label: string; hint: string; placeholder: string }[] = [
    { id: 'bug', label: 'Something is broken', hint: 'A bug: something doesn\'t work as it should.', placeholder: 'What did you do, what did you expect, and what happened instead?' },
    { id: 'idea', label: 'An idea or request', hint: 'Something new, or a better way to do something.', placeholder: 'What would you like Network Warden to do, and why would it help?' },
    { id: 'feedback', label: 'General feedback', hint: 'What you like, what\'s confusing, what\'s missing.', placeholder: 'Tell us anything.' },
  ]
  let kind = $state<FeedbackKind>('bug')
  let title = $state('')
  let body = $state('')
  let includeInfo = $state(true)
  let info = $state('')
  let repo = $state('https://github.com/luvariox/network-warden')

  get('/api/feedback/info')
    .then((r: any) => {
      info = r.info
      repo = r.repo
    })
    .catch((e) => toasts.error(e))

  const k = $derived(kinds.find((x) => x.id === kind)!)
  const ready = $derived(body.trim().length > 0)
  const draft = $derived({ kind, title, body, info: includeInfo ? info : '' })

  function open() {
    window.open(feedbackURL(repo, draft), '_blank', 'noopener')
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(feedbackText(draft))
      toasts.show('Copied. Paste it into an email or a new GitHub issue.')
    } catch {
      toasts.show('Copying was blocked by the browser. Select the text and copy it by hand.', 'error')
    }
  }
</script>

<h1>Send feedback</h1>
<p class="muted">Found a bug, have an idea, or want to say what you think? Write it here, and Network Warden fills in a GitHub issue for you. Feedback is read and gone through before every new version.</p>

<div class="card section">
  <div class="kinds" role="radiogroup" aria-label="Type of feedback">
    {#each kinds as x}
      <label class="kind card" class:active={kind === x.id}>
        <input type="radio" name="kind" value={x.id} bind:group={kind} />
        <b>{x.label}</b>
        <small class="muted">{x.hint}</small>
      </label>
    {/each}
  </div>

  <label class="field"><span>Short title (optional)</span><input bind:value={title} maxlength="120" placeholder="e.g. Discord alert won't save" /></label>
  <label class="field"><span>Details</span><textarea bind:value={body} rows="8" maxlength="5000" placeholder={k.placeholder}></textarea></label>

  <label class="row info-toggle"><input type="checkbox" bind:checked={includeInfo} /> Include app information (helps fixing bugs)</label>
  {#if includeInfo}
    <pre class="info" aria-label="App information that will be included">{info || 'Loading…'}</pre>
    <small class="muted">This has no IP addresses, network or device names, or passwords. You can still edit everything on GitHub before posting.</small>
  {/if}

  <div class="row actions">
    <button class="primary" onclick={open} disabled={!ready}>Continue on GitHub</button>
    <button onclick={copy} disabled={!ready}>Copy text instead</button>
  </div>
  <small class="muted">GitHub opens in your browser with everything filled in; you need a free GitHub account to post. Nothing is sent until you press <b>Create</b> there. Issues on GitHub are public, so leave out anything private. No GitHub account? Use <b>Copy text instead</b>.</small>
</div>

<style>
  .kinds { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .kind { display: flex; flex-direction: column; gap: 4px; padding: 10px 12px; cursor: pointer; }
  .kind input { position: absolute; opacity: 0; pointer-events: none; }
  .kind.active { border-color: var(--accent); background: var(--accent-soft); }
  .kind:focus-within { outline: 2px solid var(--accent); outline-offset: 2px; }
  textarea { width: 100%; resize: vertical; font: inherit; }
  .field { margin-bottom: 12px; }
  .info-toggle { gap: 6px; margin: 4px 0 8px; }
  .info { font-size: 12px; background: var(--panel-2); padding: 8px 10px; border-radius: 6px; white-space: pre-wrap; margin: 0 0 4px; }
  .actions { gap: 10px; margin: 14px 0 8px; }
</style>
