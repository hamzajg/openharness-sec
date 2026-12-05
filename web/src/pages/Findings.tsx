import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  api,
  Engagement,
  EvidenceFile,
  FindingDetail as FindingDetailData,
} from '../api'
import Markdown from '../components/Markdown'
import {
  Badge,
  Card,
  Drawer,
  EmptyState,
  ErrorNote,
  ListCard,
  Loading,
  OutputBlock,
  SectionTitle,
} from '../components/ui'

const STATE_TONE: Record<string, 'ok' | 'info' | 'warn' | 'danger' | 'neutral'> = {
  reported: 'ok', verified: 'info', draft: 'warn', quarantined: 'danger',
}
const SEV_TONE: Record<string, 'danger' | 'warn' | 'info' | 'neutral'> = {
  critical: 'danger', high: 'danger', medium: 'warn', low: 'info',
}

function cvssScore(cvss: FindingDetailData['cvss']): string {
  if (!cvss) return ''
  const list = Array.isArray(cvss) ? cvss : [cvss]
  const last = list[list.length - 1]
  return last?.score ? String(last.score) : ''
}

function EvidenceViewer({
  repo,
  eng,
  finding,
  ev,
  file,
  onClose,
}: {
  repo: string
  eng: string
  finding: string
  ev: string
  file: string
  onClose: () => void
}) {
  const [data, setData] = useState<EvidenceFile | null>(null)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    setData(null)
    setErr(null)
    api.evidence(repo, eng, finding, ev, file)
      .then(setData)
      .catch((e) => setErr(e?.message || 'Failed to load evidence'))
  }, [repo, eng, finding, ev, file])

  return (
    <Drawer
      open
      onClose={onClose}
      wide
      title={file}
      subtitle={`${finding} · ${ev}`}
      meta={
        data && (
          <span className="font-mono">
            {data.size} bytes{data.truncated ? ' (truncated)' : ''}
          </span>
        )
      }
    >
      {err && <ErrorNote>{err}</ErrorNote>}
      {!err && !data && <Loading label="Loading evidence…" />}
      {data && <OutputBlock text={data.text} />}
    </Drawer>
  )
}

function FindingView({ repo, eng, id }: { repo: string; eng: string; id: string }) {
  const [f, setF] = useState<FindingDetailData | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [viewer, setViewer] = useState<{
    ev: string
    file: string
  } | null>(null)

  useEffect(() => {
    setLoaded(false)
    api.finding(repo, eng, id)
      .then(setF)
      .catch((e) => setErr(e?.message || 'Failed to load finding'))
      .finally(() => setLoaded(true))
  }, [repo, eng, id])

  if (err) return <ErrorNote>{err}</ErrorNote>
  if (!loaded || !f) return <Loading label="Loading finding…" />

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={STATE_TONE[f.state] ?? 'neutral'}>{f.state}</Badge>
        <Badge tone={SEV_TONE[f.severity] ?? 'neutral'} mono>
          {f.severity || '?'}{cvssScore(f.cvss) ? ` · CVSS ${cvssScore(f.cvss)}` : ''}
        </Badge>
        <span className="font-mono text-xs text-ink-mute">{f.id}</span>
        {f.updated && (
          <span className="text-xs text-ink-faint">updated {f.updated}</span>
        )}
      </div>

      <Card className="px-5 py-4">
        <Markdown text={f.markdown} />
      </Card>

      {f.chain && (
        <section>
          <SectionTitle>Evidence chain</SectionTitle>
          <Card className="px-5 py-4">
            <Markdown text={f.chain} />
          </Card>
        </section>
      )}

      {f.evidence.length > 0 && (
        <section>
          <SectionTitle count={f.evidence.length}>Evidence</SectionTitle>
          <ListCard>
            {f.evidence.map((ev) => (
              <div key={ev.id} className="px-4 py-3">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-medium text-ink">{ev.id}</span>
                  {typeof ev.meta.command === 'string' && (
                    <span className="truncate font-mono text-[11px] text-ink-mute">
                      {ev.meta.command}
                    </span>
                  )}
                </div>
                {ev.files.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {ev.files.map((fn) => (
                      <button
                        key={fn}
                        type="button"
                        onClick={() => setViewer({ ev: ev.id, file: fn })}
                        className="rounded-full transition-opacity hover:opacity-80"
                      >
                        <Badge tone="neutral" mono>{fn}</Badge>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </ListCard>
        </section>
      )}

      {viewer && (
        <EvidenceViewer
          repo={repo}
          eng={eng}
          finding={id}
          ev={viewer.ev}
          file={viewer.file}
          onClose={() => setViewer(null)}
        />
      )}
    </div>
  )
}

export default function Findings() {
  const { repo, eng, id } = useParams()
  const [engs, setEngs] = useState<Engagement[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [sevFilter, setSevFilter] = useState('')
  const [stateFilter, setStateFilter] = useState('')

  useEffect(() => {
    api.engagements()
      .then((r) => setEngs(r.engagements))
      .catch((e) => setErr(e?.message || 'Failed to load engagements'))
      .finally(() => setLoaded(true))
  }, [])

  if (repo && eng && id) {
    return <FindingView repo={repo} eng={eng} id={id} />
  }

  const rows = engs.flatMap((e) =>
    e.findings.items.map((f) => ({ eng: e, f })),
  ).filter(({ f }) =>
    (!sevFilter || f.severity === sevFilter) &&
    (!stateFilter || f.state === stateFilter),
  )

  const sevs = [...new Set(rows.map((r) => r.f.severity).filter(Boolean))].sort()
  const states = [...new Set(rows.map((r) => r.f.state))].sort()

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value)}
          className="rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink-body"
        >
          <option value="">all severities</option>
          {sevs.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value)}
          className="rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink-body"
        >
          <option value="">all states</option>
          {states.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="text-xs text-ink-faint">{rows.length} findings</span>
      </div>

      {err && <ErrorNote>{err}</ErrorNote>}
      {!loaded ? (
        <Loading label="Loading findings…" />
      ) : rows.length === 0 ? (
        <EmptyState title="No findings match" />
      ) : (
        <ListCard>
          {rows.map(({ eng: e, f }) => (
            <Link
              key={`${e.repo}/${e.name}/${f.id}`}
              to={`/findings/${e.repo}/${e.name}/${f.id}`}
              className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-surface/60"
            >
              <Badge tone={STATE_TONE[f.state] ?? 'neutral'}>{f.state}</Badge>
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm text-ink">{f.title || f.id}</div>
                <div className="font-mono text-[11px] text-ink-mute">
                  {e.repo}/{e.name}
                </div>
              </div>
              <Badge tone={SEV_TONE[f.severity] ?? 'neutral'} mono>
                {f.severity || '?'}
              </Badge>
            </Link>
          ))}
        </ListCard>
      )}
    </div>
  )
}
