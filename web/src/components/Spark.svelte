<script lang="ts">
  // Latency sparkline for the last 10 minutes. points: [unixMs, latencyMs]; -1 = all replies lost (red tick).
  let { points = [], width = 120, height = 28, windowMs = 600_000 }: { points: [number, number][]; width?: number; height?: number; windowMs?: number } = $props()

  const geo = $derived.by(() => {
    if (!points.length) return { path: '', losses: [] as number[] }
    const end = Math.max(Date.now(), points[points.length - 1][0])
    const start = end - windowMs
    const vals = points.map((p) => p[1]).filter((v) => v > 0)
    const max = Math.max(...vals, 1) * 1.1
    const gap = windowMs / 60 // break the line where data is missing
    let path = ''
    let prevT = -Infinity
    const losses: number[] = []
    for (const [t, v] of points) {
      const x = ((t - start) / windowMs) * width
      if (x < 0) continue
      if (v < 0) {
        losses.push(x)
        prevT = -Infinity
        continue
      }
      const y = height - 2 - (v / max) * (height - 4)
      path += (t - prevT > gap ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1)
      prevT = t
    }
    return { path, losses }
  })
</script>

<svg {width} {height} viewBox="0 0 {width} {height}" aria-hidden="true">
  {#each geo.losses as x}
    <line x1={x} x2={x} y1="0" y2={height} stroke="var(--bad)" stroke-width="1.5" opacity="0.85" />
  {/each}
  <path d={geo.path} fill="none" stroke="var(--accent)" stroke-width="1.4" stroke-linejoin="round" />
</svg>
