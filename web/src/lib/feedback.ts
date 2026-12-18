// Builds a pre-filled GitHub issue (issue forms in .github/ISSUE_TEMPLATE).
export type FeedbackKind = 'bug' | 'idea' | 'feedback'
export interface FeedbackDraft { kind: FeedbackKind; title: string; body: string; info: string }

const forms: Record<FeedbackKind, { template: string; prefix: string; field: string }> = {
  bug: { template: 'bug.yml', prefix: '[Bug] ', field: 'what' },
  idea: { template: 'idea.yml', prefix: '[Idea] ', field: 'idea' },
  feedback: { template: 'feedback.yml', prefix: '[Feedback] ', field: 'feedback' },
}

// GitHub and browsers cope with long links, but stay well under the usual 8 KB limit.
const MAX_BODY = 5000

export function feedbackURL(repo: string, d: FeedbackDraft): string {
  const f = forms[d.kind]
  const title = d.title.trim() || d.body.trim().split('\n')[0].slice(0, 80)
  const p = new URLSearchParams({ template: f.template, title: f.prefix + title })
  p.set(f.field, d.body.trim().slice(0, MAX_BODY))
  if (d.info) p.set('info', d.info)
  return repo.replace(/\/$/, '') + '/issues/new?' + p.toString()
}

export function feedbackText(d: FeedbackDraft): string {
  const f = forms[d.kind]
  const title = d.title.trim() || d.body.trim().split('\n')[0].slice(0, 80)
  return [f.prefix + title, '', d.body.trim(), ...(d.info ? ['', '--- App information ---', d.info] : [])].join('\n')
}
