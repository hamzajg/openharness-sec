import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, BlueprintDetail, BlueprintSummary } from '../api'
import Markdown from '../components/Markdown'
import {
  Badge,
  Card,
  EmptyState,
  ErrorNote,
  Input,
  ListCard,
  Loading,
  SectionTitle,
} from '../components/ui'

function BlueprintView({ id }: { id: string }) {
  const [b, setB] = useState<BlueprintDetail | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)

  useEffect(() => {
    setLoaded(false)
    api.blueprint(id)
      .then(setB)
      .catch((e) => setErr(e?.message || 'Failed to load blueprint'))
      .finally(() => setLoaded(true))
  }, [id])

  if (err) return <ErrorNote>{err}</ErrorNote>
  if (!loaded || !b) return <Loading label="Loading blueprint…" />

  const meta = b.meta as Record<string, unknown>
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="alt" mono>{String(meta.id ?? b.id)}</Badge>
        <Badge tone="info">{String(meta.mode ?? '?')}</Badge>
        <Badge tone="neutral" mono>reuse ×{String(meta.reuse_count ?? 0)}</Badge>
        {meta.sealed_at ? (
          <span className="text-xs text-ink-faint">
            sealed {String(meta.sealed_at)}
          </span>
        ) : null}
      </div>
      <Card className="px-5 py-4">
        <Markdown text={b.markdown} />
      </Card>
      <Card className="px-4 py-3">
        <SectionTitle>Provenance</SectionTitle>
        <dl className="grid gap-x-6 gap-y-1 font-mono text-xs text-ink-mute sm:grid-cols-2">
          <div>spec_version: {String(meta.spec_version ?? '—')}</div>
          <div>source_engagement: {String(meta.source_engagement ?? '—')}</div>
          <div className="sm:col-span-2 break-all">
            source_repo_hash: {String(meta.source_repo_hash ?? '—')}
          </div>
        </dl>
      </Card>
    </div>
  )
}

export default function Blueprints() {
  const { id } = useParams()
  const [data, setData] = useState<{ entries: BlueprintSummary[]; spec_version: string } | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [q, setQ] = useState('')
  const [debounced, setDebounced] = useState('')

  useEffect(() => {
    const t = setTimeout(() => setDebounced(q), 250)
    return () => clearTimeout(t)
  }, [q])

  useEffect(() => {
    setLoaded(false)
    api.blueprints(debounced || undefined)
      .then(setData)
      .catch((e) => setErr(e?.message || 'Failed to load blueprints'))
      .finally(() => setLoaded(true))
  }, [debounced])

  if (id) return <BlueprintView id={id} />

  const entries = data?.entries ?? []
  return (
    <div className="space-y-4">
      <Input
        value={q}
        onChange={(e) => setQ(e.target.value)}
        placeholder="Suggest: keywords like 'sqli api fuzzing'…"
      />
      <p className="text-xs text-ink-faint">
        Advisory only — blueprints inform assessment design; every action
        still requires its own scope.py decision.
      </p>
      {err && <ErrorNote>{err}</ErrorNote>}
      {!loaded ? (
        <Loading label="Loading blueprints…" />
      ) : entries.length === 0 ? (
        <EmptyState
          title={debounced ? 'No blueprint matches' : 'No blueprints sealed yet'}
          hint="blueprint.py --distill … --seal deposits entries"
        />
      ) : (
        <ListCard>
          {entries.map((b) => (
            <Link
              key={b.id}
              to={`/blueprints/${b.id}`}
              className="flex items-center gap-3 px-4 py-3 transition-colors hover:bg-surface/60"
            >
              <Badge tone="alt" mono>{b.id}</Badge>
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm text-ink">
                  {b.archetype || b.slug}
                </div>
                <div className="text-xs text-ink-mute">
                  {b.mode}
                  {b.score > 0 && <span className="ml-2 text-accent">match ×{b.score}</span>}
                </div>
              </div>
              <Badge tone="neutral" mono>reuse ×{b.reuse_count}</Badge>
            </Link>
          ))}
        </ListCard>
      )}
    </div>
  )
}
