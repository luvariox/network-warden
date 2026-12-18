import { describe, expect, it } from 'vitest'
import { ms, pct, mbps, mb, bytes, dur, ago, levelClass, levelLabel, toLocalInput, fromLocalInput } from './format'
import { qs } from './api'

describe('format', () => {
  it('formats latency', () => {
    expect(ms(0)).toBe('–')
    expect(ms(null)).toBe('–')
    expect(ms(3.456)).toBe('3.5 ms')
    expect(ms(42.4)).toBe('42 ms')
  })
  it('formats percentages', () => {
    expect(pct(0)).toBe('0%')
    expect(pct(0.25)).toBe('0.3%')
    expect(pct(12.345, 1)).toBe('12.3%')
    expect(pct(undefined)).toBe('–')
  })
  it('formats speeds and sizes', () => {
    expect(mbps(512.4)).toBe('512 Mbps')
    expect(mbps(9.87)).toBe('9.9 Mbps')
    expect(mb(1500)).toBe('1.5 GB')
    expect(mb(7.94)).toBe('7.9 MB')
    expect(bytes(0)).toBe('0 B')
    expect(bytes(1_234_567)).toBe('1.2 MB')
  })
  it('formats durations', () => {
    expect(dur(45_000)).toBe('45s')
    expect(dur(125_000)).toBe('2m 5s')
    expect(dur(3 * 3600e3 + 60e3)).toBe('3h 1m')
    expect(dur(3 * 86400e3)).toBe('3d 0h')
    expect(ago(Date.now() - 10_000)).toBe('just now')
    expect(ago(Date.now() - 5 * 60e3)).toBe('5 min ago')
  })
  it('maps levels', () => {
    expect(levelClass('down')).toBe('bad')
    expect(levelClass('blocked')).toBe('bad')
    expect(levelClass('slow')).toBe('warn')
    expect(levelClass('weird')).toBe('muted')
    expect(levelLabel('fail')).toBe('Not working')
  })
  it('round-trips datetime-local values', () => {
    const t = new Date(2026, 11, 17, 9, 5).getTime()
    expect(toLocalInput(t)).toBe('2026-12-17T09:05')
    expect(fromLocalInput(toLocalInput(t))).toBe(t)
  })
})

describe('qs', () => {
  it('skips empty values and joins arrays', () => {
    expect(qs({ a: '', b: false, c: null, d: ['x', 'y'], e: true, f: 3 })).toBe('?d=x%2Cy&e=1&f=3')
    expect(qs({})).toBe('')
    expect(qs()).toBe('')
  })
})

import { search, staticEntries } from './search'
describe('search', () => {
  const titles = (q: string) => search(staticEntries, q).map((r) => r.title)
  it('finds settings by name and by everyday words', () => {
    expect(titles('quiet')[0]).toBe('Quiet hours')
    expect(titles('discord')).toContain('Phone & other alerts')
    expect(titles('autostart')[0]).toBe('Start with Windows')
    expect(titles('grafana')[0]).toBe('Prometheus /metrics endpoint')
  })
  it('needs every word and ignores case', () => {
    expect(titles('SPEED limit')).toContain('Data limit per speed test')
    expect(titles('zzzz')).toEqual([])
    expect(titles('   ')).toEqual([])
  })
  it('points every setting at a real place', () => {
    for (const e of staticEntries) expect(e.path.startsWith('/')).toBe(true)
  })
})

import { inlineParts } from './format'
describe('inlineParts', () => {
  it('splits bold and code without HTML', () => {
    expect(inlineParts('a **b** `c` <i>')).toEqual([{ text: 'a ' }, { text: 'b', bold: true }, { text: ' ' }, { text: 'c', code: true }, { text: ' <i>' }])
    expect(inlineParts('plain')).toEqual([{ text: 'plain' }])
  })
})
