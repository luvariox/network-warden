<script lang="ts">
  // uPlot wrapper. Re-creates the plot when data/options change and follows the container width.
  import uPlot from 'uplot'
  import { onDestroy } from 'svelte'

  let { opts, data, height = 260 }: { opts: Omit<uPlot.Options, 'width' | 'height'>; data: uPlot.AlignedData; height?: number } = $props()
  let el: HTMLDivElement
  let plot: uPlot | null = null
  let ro: ResizeObserver | null = null

  function css(name: string) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  }

  $effect(() => {
    const o = opts
    const d = data
    plot?.destroy()
    const axisColor = css('--muted')
    const grid = css('--line')
    const full: uPlot.Options = {
      ...o,
      width: el.clientWidth || 600,
      height,
      axes: (o.axes || [{}, {}]).map((a) => ({ stroke: axisColor, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid, width: 1 }, ...a })),
    }
    plot = new uPlot(full, d, el)
    ro?.disconnect()
    ro = new ResizeObserver(() => plot?.setSize({ width: el.clientWidth, height }))
    ro.observe(el)
  })

  onDestroy(() => {
    ro?.disconnect()
    plot?.destroy()
  })
</script>

<div bind:this={el} class="chart"></div>

<style>
  .chart { width: 100%; min-height: 40px; }
</style>
