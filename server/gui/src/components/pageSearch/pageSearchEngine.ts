// Organization: Data in Peta
// Author: Arpana Shrivastva

// Header page search: entry type and the match (wildcards, word forms,
// synonyms, one-letter typos). Shared by the Data in Peta GUIs; first written
// for the EasySDWAN Orchestrator.
import type { ReactNode } from 'react'

export type SearchItem = {
  id: string
  title: string
  /** Where it lives, outermost first. */
  trail: string[]
  desc: string
  keywords: string[]
  /** Result heading; groups appear in the order of their best match. */
  group: string
  icon?: ReactNode
  run: () => void
}

export type SearchInfo = { desc: string; keywords: string[] }

export const info = (desc: string, keywords: string): SearchInfo => ({
  desc,
  keywords: keywords
    .split(',')
    .map((k) => k.trim())
    .filter(Boolean),
})

const globSource = (glob: string) =>
  glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')

/** Words a query word also finds (both directions). */
const SYNONYMS: string[][] = [
  ['new', 'add', 'create', 'make'],
  ['delete', 'remove', 'clear', 'revoke'],
  ['edit', 'change', 'modify', 'rename', 'set'],
  ['update', 'upgrade', 'software', 'firmware', 'version'],
  ['export', 'download', 'save', 'pdf', 'excel', 'csv'],
  ['import', 'upload', 'load'],
  ['settings', 'config', 'configuration', 'options', 'setup', 'preferences'],
  ['list', 'view', 'show', 'manage'],
  ['license', 'licence', 'subscription'],
  ['user', 'account', 'member', 'login'],
  ['log', 'logs', 'history', 'audit'],
  ['rule', 'policy', 'policies'],
  ['alert', 'alarm', 'alarms', 'notification'],
  ['2fa', 'mfa', 'two-factor', 'otp', 'authenticator'],
  ['password', 'passphrase', 'credential'],
]
const SYN = new Map<string, string[]>()
for (const set of SYNONYMS) for (const w of set) SYN.set(w, [...new Set([...(SYN.get(w) ?? []), ...set])])

/** Crude English stem so "monitoring", "monitors" and "monitored" all find "monitor". */
export function stem(w: string): string {
  for (const suf of ['ations', 'ation', 'ings', 'ing', 'ers', 'ies', 'ed', 'es', 'er', 's']) {
    if (w.length - suf.length >= 3 && w.endsWith(suf)) return suf === 'ies' ? `${w.slice(0, -3)}y` : w.slice(0, -suf.length)
  }
  return w
}

/** One edit (insert, delete, substitute, swap) apart. */
function near(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false
  let i = 0
  while (i < a.length && i < b.length && a[i] === b[i]) i++
  if (i === a.length || i === b.length) return true
  const ra = a.slice(i + 1)
  const rb = b.slice(i + 1)
  return (
    ra === rb ||
    a.slice(i) === rb ||
    ra === b.slice(i) ||
    (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2))
  )
}

/** 3 at a word start, 2 word form or synonym, 1 inside a word or one typo away, 0 no match. */
function wordMatch(w: string, text: string, words: string[]): number {
  if (/[*?]/.test(w)) return new RegExp(globSource(w), 'i').test(text) ? 3 : 0
  if (words.some((t) => t.startsWith(w)) || (/[^a-z0-9]/.test(w) && text.includes(w))) return 3
  const s = stem(w)
  if (s !== w && words.some((t) => t.startsWith(s))) return 2
  for (const alt of SYN.get(w) ?? SYN.get(s) ?? []) {
    if (alt !== w && words.some((t) => t === alt || stem(t) === alt)) return 2
  }
  if (w.length >= 4 && text.includes(w)) return 1
  if (w.length >= 5 && words.some((t) => t.length >= 4 && (near(w, t) || near(s, stem(t))))) return 1
  return 0
}

const tokens = (s: string) => s.split(/[^a-z0-9]+/).filter(Boolean)

/** Title matches beat trail/keywords, which beat the description. */
function scoreItem(item: SearchItem, query: string): { score: number; matched: number; words: number } {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  const title = item.title.toLowerCase()
  const fields = [title, `${item.trail.join(' ')} ${item.keywords.join(' ')}`.toLowerCase(), item.desc.toLowerCase()]
  const toks = fields.map(tokens)
  const weight = [60, 30, 10]
  let score = 0
  let matched = 0
  for (const w of words) {
    let best = 0
    fields.forEach((f, i) => {
      const m = wordMatch(w, f, toks[i])
      const lead = i === 0 && m === 3 ? (title.startsWith(w) ? 40 : toks[0].some((t) => t.startsWith(w)) ? 25 : 0) : 0
      if (m) best = Math.max(best, (weight[i] * m) / 3 + lead)
    })
    if (best) {
      matched += 1
      score += best
    }
  }
  return { score, matched, words: words.length }
}

/** Matching items, best first within each group. When nothing matches every
 * word, the items matching most words are shown as closest matches (`partial`). */
export function searchItems(items: SearchItem[], query: string, perGroup = 8) {
  const all = items.map((item) => ({ item, ...scoreItem(item, query) })).filter((r) => r.matched > 0)
  const full = all.filter((r) => r.matched === r.words)
  let picked = full
  let partial = false
  if (!full.length && all.length) {
    const most = Math.max(...all.map((r) => r.matched))
    if (most >= Math.ceil(all[0].words / 2)) {
      picked = all.filter((r) => r.matched === most)
      partial = true
    }
  }
  picked.sort(
    (a, b) =>
      b.score - a.score || a.item.title.length - b.item.title.length || a.item.title.localeCompare(b.item.title),
  )
  const order: string[] = []
  for (const it of items) if (!order.includes(it.group)) order.push(it.group)
  const groups = order
    .map((group) => {
      const rows = picked.filter((r) => r.item.group === group).slice(0, perGroup)
      return { group, best: rows[0]?.score ?? -1, items: rows.map((r) => r.item) }
    })
    .filter((g) => g.items.length > 0)
    .sort((a, b) => b.best - a.best)
    .map(({ group, items: rows }) => ({ group, items: rows }))
  return { groups, partial }
}
