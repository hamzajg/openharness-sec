import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, Engagement, Overview as OverviewData } from '../api'
import {
  Badge,
  Card,
  EmptyState,
  ErrorNote,
  ListCard,
  Loading,
  SectionTitle,
  StatCard,
} from '../components/ui'

const SEV_TONE: Record<string, 'danger' | 'warn' | 'info' | 'neutral'> = {
  critical: 'danger',
  high: 'danger',
  medium: 'warn',
  low: 'info',
}

export default function Overview() {
  const [data, setData] = useState<OverviewData | null>(null)
  const [engs, setEngs] = useState<Engagement[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)

  useEffect(() => {
    Promise.all([api.overview(), api.engagements()])
      .then(([o, e]) => {
        setData(o)
        setEngs(e.engagements)
      })
      .catch((e) => setErr(e?.message || 'Failed to load overview'))
      .finally(() => setLoaded(true))
  }, [])

  if (err) return <ErrorNote>{err}</ErrorNote>
  if (!loaded || !data) return <Loading label="Loading overview…" />

  const f = data.findings
  const sevEntries = Object.entries(f.by_severity).sort(
    (a, b) => ['critical', 'high', 'medium', 'low'].indexOf(a[0]) -
      ['critical', 'high', 'medium', 'low'].indexOf(b[0]),
  )

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard label="Engagements" value={data.engagements}
          sub={Object.entries(data.modes).map(([m, n]) => `${m}×${n}`).join(' · ') || 'none'} />
        <StatCard label="Findings" value={f.total}
          sub={Object.entries(f.by_state).map(([s, n]) => `${s}×${n}`).join(' · ') || 'none'} />
        <StatCard label="Halted" value={data.halted}
          tone={data.halted ? 'text-danger' : 'text-ok'}
          sub="oracle kill switch" />
        <StatCard label="Blueprints" value={data.blueprints}
          sub={`spec ${data.spec_version}`} />
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        {sevEntries.length > 0 && (
          <Card className="px-4 py-3">
            <SectionTitle>Findings by severity</SectionTitle>
            <div className="flex flex-wrap gap-2">
              {sevEntries.map(([sev, n]) => (
                <Badge key={sev} tone={SEV_TONE[sev] ?? 'neutral'}>
                  {sev} × {n}
                </Badge>
              ))}
            </div>
          </Card>
        )}
        <Card className="px-4 py-3">
          <SectionTitle>Libraries</SectionTitle>
          <div className="flex flex-wrap gap-2">
            <Badge tone="info">toolkit techniques × {data.techniques_toolkit}</Badge>
            {data.repos.filter((r) => r !== 'toolkit').map((r) => (
              <Badge key={r} tone="neutral">repo: {r}</Badge>
            ))}
          </div>
        </Card>
      </div>

      <section>
        <SectionTitle count={engs.length}>Engagements</SectionTitle>
        {engs.length === 0 ? (
          <EmptyState
            title="No engagements yet"
            hint="scaffold one with skills/scaffold.py --repo-root sources/<repo>"
          />
        ) : (
          <ListCard>
            {engs.map((e) => (
              <Link
                key={`${e.repo}/${e.name}`}
                to={`/engagements/${e.repo}/${e.name}`}
                className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-surface/60"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium text-ink">
                      {e.name}
                    </span>
                    {e.halted && <Badge tone="danger">halted</Badge>}
                    {!e.validated && <Badge tone="warn">unvalidated</Badge>}
                  </div>
                  <div className="mt-0.5 text-xs text-ink-mute">
                    {e.repo} · {e.mode || 'no mode'} · {e.principal || 'no principal'}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2 text-xs text-ink-mute">
                  <Badge tone="neutral" mono>{e.findings.total} findings</Badge>
                  <Badge tone="neutral" mono>
                    {e.scenarios.done}/{e.scenarios.total} scenarios
                  </Badge>
                </div>
              </Link>
            ))}
          </ListCard>
        )}
      </section>
    </div>
  )
}
