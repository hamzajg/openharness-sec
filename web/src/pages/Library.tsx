import { useEffect, useState } from 'react'
import { api, Repo, Technique } from '../api'
import {
  Badge,
  Card,
  EmptyState,
  ErrorNote,
  ListCard,
  Loading,
  SectionTitle,
  Toolbar,
} from '../components/ui'

export default function Library() {
  const [repos, setRepos] = useState<Repo[]>([])
  const [repo, setRepo] = useState('toolkit')
  const [techs, setTechs] = useState<Technique[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [catFilter, setCatFilter] = useState('')

  useEffect(() => {
    api.repos()
      .then((r) => setRepos(r.repos))
      .catch(() => setRepos([{ name: 'toolkit', path: '', toolkit: true }]))
  }, [])

  useEffect(() => {
    setLoaded(false)
    setErr(null)
    api.techniques(repo)
      .then((r) => setTechs(r.techniques))
      .catch((e) => setErr(e?.message || 'Failed to load techniques'))
      .finally(() => setLoaded(true))
  }, [repo])

  const cats = [...new Set(techs.map((t) => t.category).filter(Boolean))].sort()
  const visible = catFilter ? techs.filter((t) => t.category === catFilter) : techs

  return (
    <div className="space-y-4">
      <Toolbar>
        <div className="flex flex-wrap gap-1.5">
          {repos.map((r) => (
            <button
              key={r.name}
              onClick={() => setRepo(r.name)}
              className={
                repo === r.name
                  ? 'rounded-lg bg-accent/15 px-3 py-1.5 text-xs font-medium text-accent ring-1 ring-accent/30'
                  : 'rounded-lg px-3 py-1.5 text-xs text-ink-mute hover:bg-surface/60 hover:text-ink'
              }
            >
              {r.name}
            </button>
          ))}
        </div>
        {cats.length > 0 && (
          <select
            value={catFilter}
            onChange={(e) => setCatFilter(e.target.value)}
            className="rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink-body"
          >
            <option value="">all categories</option>
            {cats.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        )}
      </Toolbar>

      {err && <ErrorNote>{err}</ErrorNote>}
      {!loaded ? (
        <Loading label="Loading techniques…" />
      ) : visible.length === 0 ? (
        <EmptyState
          title={`No techniques in ${repo}`}
          hint="library.py --ingest deposits entries at engagement close"
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {visible.map((t) => (
            <Card key={t.slug} className="px-4 py-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono text-xs font-semibold text-accent">{t.id}</div>
                  <div className="mt-0.5 text-sm text-ink">{t.title || t.slug}</div>
                </div>
                <Badge tone="neutral" mono>reuse ×{t.reuse_count}</Badge>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {t.category && <Badge tone="info">{t.category}</Badge>}
                {(t.mitre ?? []).map((m) => (
                  <Badge key={m} tone="neutral" mono>{m}</Badge>
                ))}
                {(t.modes ?? []).map((m) => (
                  <Badge key={m} tone="alt">{m}</Badge>
                ))}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
