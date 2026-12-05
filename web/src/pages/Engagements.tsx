import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, Decision, Engagement, Report, ScenarioItem } from '../api'
import Markdown from '../components/Markdown'
import {
  Badge,
  Card,
  EmptyState,
  ErrorNote,
  ListCard,
  LiveBadge,
  Loading,
  SectionTitle,
  StatCard,
} from '../components/ui'

const STATE_TONE: Record<string, 'ok' | 'info' | 'warn' | 'danger' | 'neutral'> = {
  reported: 'ok', verified: 'info', draft: 'warn', quarantined: 'danger',
}

function fmtTs(s: string) {
  return s ? s.replace('T', ' ').replace(/Z$/, '') : '—'
}

/* ---------------------------------------------------------- detail */

function EngagementDetail({ repo, name }: { repo: string; name: string }) {
  const [eng, setEng] = useState<Engagement | null>(null)
  const [scen, setScen] = useState<ScenarioItem[]>([])
  const [decisions, setDecisions] = useState<Decision[]>([])
  const [report, setReport] = useState<Report | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [live, setLive] = useState(false)

  const load = useCallback(() => {
    return Promise.all([
      api.engagement(repo, name),
      api.scenarios(repo, name).catch(() => null),
      api.decisions(repo, name, 100).catch(() => null),
      api.report(repo, name).catch(() => null),
    ])
      .then(([e, s, d, r]) => {
        setEng(e)
        setScen(s?.items ?? [])
        setDecisions(d?.decisions ?? [])
        setReport(r)
      })
      .catch((e) => setErr(e?.message || 'Failed to load engagement'))
  }, [repo, name])

  useEffect(() => {
    setLoaded(false)
    setErr(null)
    load().finally(() => setLoaded(true))
  }, [load])

  // Live updates: server-sent events fire whenever decisions.log,
  // SCENARIOS.md, finding states or the halt flag change on disk.
  useEffect(() => {
    const es = new EventSource(api.eventsUrl(repo, name))
    es.addEventListener('update', () => load())
    es.onopen = () => setLive(true)
    es.onerror = () => setLive(false)
    return () => es.close()
  }, [repo, name, load])

  if (err) return <ErrorNote>{err}</ErrorNote>
  if (!loaded || !eng) return <Loading label="Loading engagement…" />

  const sections = [...new Set(scen.map((s) => s.section).filter(Boolean))]

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="info" mono>{eng.mode || 'no mode'}</Badge>
        <Badge tone={eng.validated ? 'ok' : 'warn'}>
          {eng.validated ? 'validated' : 'unvalidated'}
        </Badge>
        {eng.halted && <Badge tone="danger">halted</Badge>}
        <Badge tone="neutral" mono>spec {eng.spec_version || '?'}</Badge>
        <LiveBadge live={live} />
        <span className="text-xs text-ink-mute">
          principal {eng.principal || '—'} · window {fmtTs(eng.window_start)} → {fmtTs(eng.window_end)}
        </span>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard label="Decisions" value={eng.decisions.total}
          sub={Object.entries(eng.decisions.by_result).map(([k, v]) => `${k}×${v}`).join(' · ')} />
        <StatCard label="Scenarios" value={`${eng.scenarios.done}/${eng.scenarios.total}`}
          sub="checklist coverage" />
        <StatCard label="Findings" value={eng.findings.total}
          sub={Object.entries(eng.findings.by_state).map(([k, v]) => `${k}×${v}`).join(' · ')} />
        <StatCard label="Authorize calls" value={eng.decisions.by_class['exploit'] ?? 0}
          tone="text-warn" sub="exploit-class decisions" />
      </div>

      {Object.keys(eng.decisions.by_class).length > 0 && (
        <Card className="px-4 py-3">
          <SectionTitle>Decisions by class / egress</SectionTitle>
          <div className="flex flex-wrap gap-2">
            {Object.entries(eng.decisions.by_class).sort().map(([k, v]) => (
              <Badge key={k} tone="info" mono>{k} × {v}</Badge>
            ))}
            {Object.entries(eng.decisions.by_egress).sort().map(([k, v]) => (
              <Badge key={`e-${k}`} tone="neutral" mono>egress:{k} × {v}</Badge>
            ))}
          </div>
        </Card>
      )}

      {scen.length > 0 && (
        <section>
          <SectionTitle count={scen.length}>Scenarios</SectionTitle>
          <div className="space-y-4">
            {sections.map((sec) => (
              <div key={sec}>
                <div className="mb-1.5 text-xs font-medium text-ink-dim">{sec}</div>
                <ListCard>
                  {scen.filter((s) => s.section === sec).map((s) => (
                    <div key={s.id} className="flex items-start gap-3 px-4 py-2.5">
                      <span className={s.done ? 'text-ok' : 'text-ink-faint'}>
                        {s.done ? '☑' : '☐'}
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="text-sm text-ink-body">
                          <span className="font-mono text-xs text-ink-mute">{s.id}</span>{' '}
                          {s.title}
                        </div>
                        {s.finding && (
                          <Link
                            to={`/findings/${repo}/${name}/${s.finding}`}
                            className="mt-0.5 inline-block font-mono text-[11px] text-accent hover:underline"
                          >
                            → {s.finding}
                          </Link>
                        )}
                      </div>
                    </div>
                  ))}
                </ListCard>
              </div>
            ))}
          </div>
        </section>
      )}

      <section>
        <SectionTitle count={eng.findings.items.length}>Findings</SectionTitle>
        {eng.findings.items.length === 0 ? (
          <EmptyState title="No findings recorded" />
        ) : (
          <ListCard>
            {eng.findings.items.map((f) => (
              <Link
                key={f.id}
                to={`/findings/${repo}/${name}/${f.id}`}
                className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-surface/60"
              >
                <Badge tone={STATE_TONE[f.state] ?? 'neutral'}>{f.state}</Badge>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm text-ink">{f.title || f.id}</div>
                  <div className="font-mono text-[11px] text-ink-mute">{f.id}</div>
                </div>
                <Badge tone={SEV_TONE_F[f.severity] ?? 'neutral'} mono>
                  {f.severity || '?'}
                </Badge>
              </Link>
            ))}
          </ListCard>
        )}
      </section>

      {report && report.markdown && (
        <section>
          <SectionTitle>Report{report.file ? ` — ${report.file}` : ''}</SectionTitle>
          <Card className="px-5 py-4">
            <details>
              <summary className="cursor-pointer text-sm font-medium text-accent">
                View compiled report
              </summary>
              <div className="mt-4">
                <Markdown text={report.markdown} />
              </div>
            </details>
          </Card>
        </section>
      )}

      {decisions.length > 0 && (
        <section>
          <SectionTitle count={decisions.length}>Recent decisions</SectionTitle>
          <Card className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-ink-mute">
                  <th className="px-3 py-2">id</th>
                  <th className="px-3 py-2">ts</th>
                  <th className="px-3 py-2">action</th>
                  <th className="px-3 py-2">result</th>
                  <th className="px-3 py-2">class</th>
                  <th className="px-3 py-2">egress</th>
                  <th className="px-3 py-2">tool</th>
                </tr>
              </thead>
              <tbody>
                {[...decisions].reverse().slice(0, 50).map((d, i) => (
                  <tr key={d.id ?? i} className="border-b border-line/60 last:border-0">
                    <td className="px-3 py-1.5 font-mono text-xs text-ink-mute">{d.id ?? '—'}</td>
                    <td className="px-3 py-1.5 font-mono text-xs text-ink-mute">{fmtTs(String(d.ts ?? ''))}</td>
                    <td className="px-3 py-1.5 text-ink-body">{String(d.action ?? '')}</td>
                    <td className="px-3 py-1.5">
                      <Badge tone={d.result === 'allowed' ? 'ok' : d.result === 'refused' ? 'warn' : 'neutral'}>
                        {String(d.result ?? '')}
                      </Badge>
                    </td>
                    <td className="px-3 py-1.5 font-mono text-xs text-ink-body">{String(d.action_class ?? '')}</td>
                    <td className="px-3 py-1.5 font-mono text-xs text-ink-body">{String(d.egress ?? '')}</td>
                    <td className="px-3 py-1.5 font-mono text-xs text-ink-mute">{String(d.tool ?? '')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </section>
      )}
    </div>
  )
}

const SEV_TONE_F: Record<string, 'danger' | 'warn' | 'info' | 'neutral'> = {
  critical: 'danger', high: 'danger', medium: 'warn', low: 'info',
}

/* ------------------------------------------------------------ list */

export default function Engagements() {
  const { repo, name } = useParams()
  const [engs, setEngs] = useState<Engagement[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [filter, setFilter] = useState('')

  useEffect(() => {
    api.engagements()
      .then((r) => setEngs(r.engagements))
      .catch((e) => setErr(e?.message || 'Failed to load engagements'))
      .finally(() => setLoaded(true))
  }, [])

  if (repo && name) return <EngagementDetail repo={repo} name={name} />

  const q = filter.trim().toLowerCase()
  const visible = q
    ? engs.filter((e) =>
        `${e.repo} ${e.name} ${e.mode} ${e.principal}`.toLowerCase().includes(q))
    : engs

  return (
    <div className="space-y-4">
      <input
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="Filter by repo, name, mode, principal…"
        className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-sm text-ink placeholder:text-ink-faint focus:border-accent focus:outline-none"
      />
      {err && <ErrorNote>{err}</ErrorNote>}
      {!loaded ? (
        <Loading label="Loading engagements…" />
      ) : visible.length === 0 ? (
        <EmptyState title="No engagements found" />
      ) : (
        <ListCard>
          {visible.map((e) => (
            <Link
              key={`${e.repo}/${e.name}`}
              to={`/engagements/${e.repo}/${e.name}`}
              className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-surface/60"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="truncate text-sm font-medium text-ink">{e.name}</span>
                  {e.halted && <Badge tone="danger">halted</Badge>}
                  {!e.validated && <Badge tone="warn">unvalidated</Badge>}
                </div>
                <div className="mt-0.5 text-xs text-ink-mute">
                  {e.repo} · {e.mode || '—'} · spec {e.spec_version || '?'}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-2 text-xs text-ink-mute">
                <Badge tone="neutral" mono>{e.decisions.total} decisions</Badge>
                <Badge tone="neutral" mono>{e.findings.total} findings</Badge>
              </div>
            </Link>
          ))}
        </ListCard>
      )}
    </div>
  )
}
