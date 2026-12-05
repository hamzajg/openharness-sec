const BASE = '/api'

async function _fetch<T>(path: string): Promise<T> {
  const res = await fetch(BASE + path)
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`HTTP ${res.status}: ${text || res.statusText}`)
  }
  return (await res.json()) as T
}

const qs = (params: Record<string, string | undefined>) => {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) p.set(k, v)
  const s = p.toString()
  return s ? `?${s}` : ''
}

/* ------------------------------------------------------------- types */

export interface Repo {
  name: string
  path: string
  toolkit: boolean
}

export interface Cvss {
  vector?: string
  score?: string
  ts?: string
  reason?: string
}

export interface FindingSummary {
  id: string
  state: string
  severity: string
  type: string
  title: string
  cvss: Cvss | Cvss[] | null
  updated: string
}

export interface Engagement {
  repo: string
  name: string
  mode: string
  validated: boolean
  principal: string
  spec_version: string
  validated_at: string
  window_start: string
  window_end: string
  halted: boolean
  decisions: {
    total: number
    by_result: Record<string, number>
    by_class: Record<string, number>
    by_egress: Record<string, number>
  }
  scenarios: { total: number; done: number }
  findings: {
    total: number
    by_state: Record<string, number>
    items: FindingSummary[]
  }
}

export interface ScenarioItem {
  id: string
  done: boolean
  title: string
  section: string
  finding: string
}

export interface Decision {
  id?: string
  ts?: string
  action?: string
  result?: string
  action_class?: string
  egress?: string
  targets?: string[]
  tool?: string
  reason?: string
  [k: string]: unknown
}

export interface EvidenceItem {
  id: string
  meta: Record<string, unknown>
  files: string[]
}

export interface FindingDetail extends FindingSummary {
  markdown: string
  chain: string
  evidence: EvidenceItem[]
}

export interface Report {
  reports: string[]
  file: string | null
  markdown: string
  manifest: Record<string, unknown> | null
}

export interface Technique {
  id: string
  slug: string
  title: string
  category: string
  mitre: string[]
  modes: string[]
  reuse_count: number
  created: string
}

export interface BlueprintSummary {
  id: string
  slug: string
  archetype: string
  mode: string
  mitre: string[]
  reuse_count: number
  sealed_at: string
  source_repo_hash: string
  score: number
}

export interface BlueprintDetail {
  id: string
  meta: Record<string, unknown>
  markdown: string
}

export interface EvidenceFile {
  id: string
  eid: string
  file: string
  size: number
  truncated: boolean
  text: string
}

export interface EngagementSnapshot {
  ts: string
  decisions_total: number
  decisions_allowed: number
  findings: Record<string, string>
  scenarios: { done: number; total: number }
  halted: boolean
}

export interface Overview {
  spec_version: string
  repos: string[]
  engagements: number
  modes: Record<string, number>
  halted: number
  findings: {
    total: number
    by_state: Record<string, number>
    by_severity: Record<string, number>
  }
  techniques_toolkit: number
  blueprints: number
}

/* ------------------------------------------------------------- calls */

export const api = {
  overview: () => _fetch<Overview>('/overview'),
  repos: () => _fetch<{ repos: Repo[] }>('/repos'),
  engagements: (repo?: string) =>
    _fetch<{ engagements: Engagement[] }>(`/engagements${qs({ repo })}`),
  engagement: (repo: string, name: string) =>
    _fetch<Engagement>(`/engagement${qs({ repo, name })}`),
  finding: (repo: string, name: string, id: string) =>
    _fetch<FindingDetail>(`/finding${qs({ repo, name, id })}`),
  report: (repo: string, name: string, file?: string) =>
    _fetch<Report>(`/report${qs({ repo, name, file })}`),
  scenarios: (repo: string, name: string) =>
    _fetch<{ total: number; done: number; items: ScenarioItem[] }>(
      `/scenarios${qs({ repo, name })}`,
    ),
  decisions: (repo: string, name: string, limit = 200) =>
    _fetch<{ decisions: Decision[] }>(
      `/decisions${qs({ repo, name, limit: String(limit) })}`,
    ),
  techniques: (repo: string) =>
    _fetch<{ repo: string; techniques: Technique[] }>(
      `/techniques${qs({ repo })}`,
    ),
  blueprints: (q?: string) =>
    _fetch<{ entries: BlueprintSummary[]; head: string | null; spec_version: string }>(
      `/blueprints${qs({ q })}`,
    ),
  blueprint: (id: string) =>
    _fetch<BlueprintDetail>(`/blueprints/detail${qs({ id })}`),
  evidence: (repo: string, name: string, id: string, eid: string, file: string) =>
    _fetch<EvidenceFile>(`/evidence${qs({ repo, name, id, eid, file })}`),
  /** SSE stream URL for live engagement updates (EventSource). */
  eventsUrl: (repo: string, name: string) =>
    `${BASE}/events${qs({ repo, name })}`,
}
