import { Link, Route, Routes, useLocation } from 'react-router-dom'
import type { ComponentType } from 'react'
import Overview from './pages/Overview'
import Engagements from './pages/Engagements'
import Findings from './pages/Findings'
import Library from './pages/Library'
import Blueprints from './pages/Blueprints'
import {
  IconBlueprints,
  IconFindings,
  IconLoops,
  IconOverview,
  IconSkills,
  type IconProps,
} from './components/icons'
import { cn } from './components/ui'

interface NavItem {
  to: string
  label: string
  title: string
  description: string
  Icon: ComponentType<IconProps>
  end?: boolean
}

/** Single source of truth for the nav and the page headers. */
const NAV: NavItem[] = [
  {
    to: '/',
    label: 'Overview',
    title: 'Overview',
    description: 'Authorized security engagements across your target repos — read-only.',
    Icon: IconOverview,
    end: true,
  },
  {
    to: '/engagements',
    label: 'Engagements',
    title: 'Engagements',
    description: 'Pentest working dirs — scope, decisions, scenarios, reports.',
    Icon: IconLoops,
  },
  {
    to: '/findings',
    label: 'Findings',
    title: 'Findings',
    description: 'Vulnerability findings with evidence chains and CVSS scoring.',
    Icon: IconFindings,
  },
  {
    to: '/library',
    label: 'Library',
    title: 'Technique Library',
    description: 'Hash-chained techniques — per-repo plus toolkit seeds.',
    Icon: IconSkills,
  },
  {
    to: '/blueprints',
    label: 'Blueprints',
    title: 'Blueprints',
    description: 'Sanitized, hash-chained engagement patterns — advisory only.',
    Icon: IconBlueprints,
  },
]

function useActiveItem() {
  const { pathname } = useLocation()
  return (
    NAV.find((n) => (n.end ? pathname === n.to : pathname.startsWith(n.to))) ?? NAV[0]
  )
}

function Brand({ className }: { className?: string }) {
  return (
    <Link to="/" className={cn('flex items-center gap-2.5', className)}>
      <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg bg-accent/15 ring-1 ring-accent/30">
        <IconFindings className="h-4 w-4 text-accent" />
      </span>
      <span className="min-w-0">
        <span className="block text-sm font-semibold tracking-tight text-ink">openharness-sec</span>
        <span className="block text-[10px] uppercase tracking-wider text-ink-faint">
          observer · spec 1.3.0
        </span>
      </span>
    </Link>
  )
}

function SidebarLink({ item, active }: { item: NavItem; active: boolean }) {
  return (
    <Link
      to={item.to}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'group flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors',
        active
          ? 'bg-accent/10 text-accent ring-1 ring-inset ring-accent/20'
          : 'text-ink-dim hover:bg-surface/60 hover:text-ink',
      )}
    >
      <item.Icon
        className={cn(
          'h-4 w-4 shrink-0',
          active ? 'text-accent' : 'text-ink-faint group-hover:text-ink-dim',
        )}
      />
      {item.label}
    </Link>
  )
}

function MobileNavLink({ item, active }: { item: NavItem; active: boolean }) {
  return (
    <Link
      to={item.to}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors',
        active ? 'bg-accent/10 text-accent' : 'text-ink-mute hover:bg-surface/60 hover:text-ink',
      )}
    >
      <item.Icon className={cn('h-3.5 w-3.5', active ? 'text-accent' : 'text-ink-faint')} />
      {item.label}
    </Link>
  )
}

export default function App() {
  const active = useActiveItem()

  return (
    <div className="min-h-full lg:grid lg:grid-cols-[16rem_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only rounded-lg bg-surface px-3 py-2 text-sm font-medium text-ink ring-2 ring-accent focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50"
      >
        Skip to content
      </a>

      <aside className="hidden border-r border-line lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col">
        <div className="px-4 py-5">
          <Brand />
        </div>
        <nav aria-label="Primary" className="flex-1 space-y-1 px-3">
          {NAV.map((item) => (
            <SidebarLink key={item.to} item={item} active={item.to === active.to} />
          ))}
        </nav>
        <div className="border-t border-line px-5 py-4 text-[11px] leading-relaxed text-ink-faint">
          Read-only observer — every action still passes scope.py.
        </div>
      </aside>

      <div className="flex min-h-full min-w-0 flex-col">
        <header className="sticky top-0 z-20 border-b border-line bg-canvas/85 backdrop-blur">
          <div className="mx-auto w-full max-w-6xl px-4 md:px-8">
            <div className="py-3 lg:py-4">
              <Brand className="mb-3 lg:hidden" />
              <h1 className="truncate text-base font-semibold tracking-tight text-ink lg:text-lg">
                {active.title}
              </h1>
              <p className="mt-0.5 text-xs text-ink-mute">{active.description}</p>
            </div>
            <nav aria-label="Primary" className="-mx-1 flex gap-1 overflow-x-auto px-1 pb-3 lg:hidden">
              {NAV.map((item) => (
                <MobileNavLink key={item.to} item={item} active={item.to === active.to} />
              ))}
            </nav>
          </div>
        </header>

        <main id="main" tabIndex={-1} className="flex-1 outline-none">
          <div className="mx-auto w-full max-w-6xl px-4 py-6 md:px-8 md:py-8">
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/engagements" element={<Engagements />} />
              <Route path="/engagements/:repo/:name" element={<Engagements />} />
              <Route path="/findings" element={<Findings />} />
              <Route path="/findings/:repo/:eng/:id" element={<Findings />} />
              <Route path="/library" element={<Library />} />
              <Route path="/blueprints" element={<Blueprints />} />
              <Route path="/blueprints/:id" element={<Blueprints />} />
            </Routes>
          </div>
        </main>
      </div>
    </div>
  )
}
