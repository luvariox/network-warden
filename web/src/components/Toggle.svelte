<script lang="ts">
  import type { Snippet } from 'svelte'
  let {
    checked = $bindable(false),
    label,
    hint = '',
    disabled = false,
    onchange,
    children,
  }: { checked?: boolean; label: string; hint?: string; disabled?: boolean; onchange?: (v: boolean) => void; children?: Snippet } = $props()
  const id = 'tg' + Math.random().toString(36).slice(2, 8)
</script>

<div class="toggle-row">
  <div class="text">
    <label for={id}><b>{label}</b></label>
    {#if hint}<small class="muted">{hint}</small>{/if}
    {#if children}{@render children()}{/if}
  </div>
  <label class="switch">
    <input {id} type="checkbox" bind:checked {disabled} onchange={() => onchange?.(checked)} />
    <span></span>
  </label>
</div>
