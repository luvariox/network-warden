import { describe, expect, it } from 'vitest'
import { feedbackURL, feedbackText } from './feedback'

describe('feedback link', () => {
  const repo = 'https://github.com/luvariox/network-warden'
  it('fills the right GitHub form fields', () => {
    const u = new URL(feedbackURL(repo, { kind: 'bug', title: '', body: 'Discord won\'t save\nmore', info: 'Network Warden 2.0' }))
    expect(u.pathname).toBe('/luvariox/network-warden/issues/new')
    expect(u.searchParams.get('template')).toBe('bug.yml')
    expect(u.searchParams.get('title')).toBe("[Bug] Discord won't save")
    expect(u.searchParams.get('what')).toBe("Discord won't save\nmore")
    expect(u.searchParams.get('info')).toBe('Network Warden 2.0')
    const i = new URL(feedbackURL(repo, { kind: 'idea', title: 'Dark charts', body: 'x', info: '' }))
    expect(i.searchParams.get('template')).toBe('idea.yml')
    expect(i.searchParams.get('idea')).toBe('x')
    expect(i.searchParams.has('info')).toBe(false)
  })
  it('keeps links a safe length', () => {
    expect(feedbackURL(repo, { kind: 'feedback', title: 't', body: 'a'.repeat(20000), info: '' }).length).toBeLessThan(8000)
  })
  it('makes copyable text', () => {
    expect(feedbackText({ kind: 'feedback', title: 'Hi', body: 'Nice', info: 'v2' })).toBe('[Feedback] Hi\n\nNice\n\n--- App information ---\nv2')
  })
})
