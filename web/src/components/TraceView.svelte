<script lang="ts">
  import type { TraceResult } from '../lib/api'
  import { ms, pct, dateTime } from '../lib/format'
  let { trace }: { trace: TraceResult } = $props()
</script>

<p>{trace.summary} <small class="muted">· {dateTime(trace.at)} · {trace.reason}</small></p>
{#if trace.asPath?.length}
  <p class="muted">Networks crossed: {trace.asPath.join(' → ')}</p>
{/if}
<div class="table-wrap">
  <table>
    <thead><tr><th class="num">#</th><th>Address</th><th>Network</th><th class="num">Loss</th><th class="num">Avg</th><th class="num">Best</th><th class="num">Worst</th></tr></thead>
    <tbody>
      {#each trace.hops as h}
        <tr>
          <td class="num">{h.ttl}</td>
          <td class="mono">{h.ip || '* (no reply)'}{#if h.host}<br /><small class="muted">{h.host}</small>{/if}</td>
          <td>{h.asName || (h.asn ? 'AS' + h.asn : '')}{#if h.cc} <small class="muted">{h.cc}</small>{/if}</td>
          <td class="num" class:bad={h.loss > 0 && h.ip}>{h.ip ? pct(h.loss) : ''}</td>
          <td class="num">{ms(h.avg)}</td>
          <td class="num">{ms(h.best)}</td>
          <td class="num">{ms(h.worst)}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
<small class="muted">Loss on a middle hop alone is usually harmless (routers deprioritise replies). It matters when it continues to every hop after it.</small>

<style>
  td.bad { color: var(--warn); }
</style>
