import { useQuery } from "@tanstack/react-query";
import { BookOpenCheck, FlaskConical, FolderGit2, LayoutDashboard, Menu, Plus, Search, X } from "lucide-react";
import { Suspense, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { api } from "@/api/client";
import { Logo } from "@/components/brand/Logo";
import { Skeleton } from "@/components/ui/primitives";
import { Breadcrumbs } from "./Breadcrumbs";
import { CommandPalette } from "./CommandPalette";
import { NewScanModal, ShortcutsModal } from "./Dialogs";
import { UserMenu } from "./UserMenu";

const NAV = [
  { group: "Overview", items: [
    { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
    { to: "/projects", label: "Projects", icon: FolderGit2 },
  ] },
  { group: "Tools", items: [
    { to: "/playground", label: "Playground", icon: FlaskConical },
    { to: "/rules", label: "Rule catalogue", icon: BookOpenCheck },
  ] },
];

const GO_KEYS: Record<string, string> = { d: "/", p: "/projects", y: "/playground", r: "/rules" };

export function Shell() {
  const nav = useNavigate();
  const loc = useLocation();
  // the mobile navigation closes on its own when the route changes: remember where it was opened rather than reset it in an effect
  const [openAt, setOpenAt] = useState<string | null>(null);
  const open = openAt === loc.pathname;
  const setOpen = (v: boolean) => setOpenAt(v ? loc.pathname : null);
  const [dialog, setDialog] = useState<"palette" | "scan" | "keys" | null>(null);
  const projects = useQuery({ queryKey: ["projects"], queryFn: api.projects, staleTime: 30_000 });
  const pendingG = useRef<number | null>(null);

  useEffect(() => {
    const typing = (t: EventTarget | null) => !!(t as HTMLElement | null)?.closest?.("input, textarea, select, [contenteditable], [role=dialog]");
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setDialog((d) => (d === "palette" ? null : "palette"));
        return;
      }
      if (typing(e.target) || e.metaKey || e.ctrlKey || e.altKey) return;
      if (pendingG.current !== null) {
        window.clearTimeout(pendingG.current);
        pendingG.current = null;
        const dest = GO_KEYS[e.key];
        if (dest) {
          e.preventDefault();
          nav(dest);
          return;
        }
      }
      if (e.key === "g") pendingG.current = window.setTimeout(() => (pendingG.current = null), 900);
      else if (e.key === "n") {
        e.preventDefault();
        setDialog("scan");
      } else if (e.key === "?") {
        e.preventDefault();
        setDialog("keys");
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [nav]);

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className="sidebar" data-open={open || undefined} aria-label="Primary">
        <div className="sidebar-brand">
          <NavLink to="/" aria-label="SecureScan home">
            <Logo size={34} />
          </NavLink>
          <button className="btn btn--ghost btn--icon btn--sm sidebar-close" onClick={() => setOpen(false)} aria-label="Close navigation">
            <X />
          </button>
        </div>

        <button className="sidebar-cta" onClick={() => setDialog("scan")}>
          <Plus aria-hidden /> New scan <kbd>N</kbd>
        </button>

        {NAV.map((g) => (
          <nav key={g.group} className="sidebar-group" aria-label={g.group}>
            <div className="sidebar-section-title">{g.group}</div>
            {g.items.map((n) => (
              <NavLink key={n.to} to={n.to} end={n.end} className="nav-link">
                <n.icon aria-hidden />
                {n.label}
              </NavLink>
            ))}
          </nav>
        ))}

        {projects.data && projects.data.length > 0 && (
          <nav className="sidebar-group" aria-label="Recent projects">
            <div className="sidebar-section-title">Projects</div>
            {projects.data.slice(0, 7).map((p) => (
              <NavLink key={p.id} to={`/projects/${p.id}`} className="nav-link nav-link--sub">
                <span className={`dot-grade grade--${p.grade && "ABCDF".includes(p.grade) ? p.grade : "none"}`} aria-hidden />
                <span className="truncate">{p.name}</span>
                {p.grade && <span className="nav-grade">{p.grade}</span>}
              </NavLink>
            ))}
          </nav>
        )}
        <div className="sidebar-foot">
          <button className="sidebar-hint" onClick={() => setDialog("keys")}>
            Press <kbd>?</kbd> for shortcuts
          </button>
        </div>
      </aside>
      {open && <div className="scrim" onClick={() => setOpen(false)} aria-hidden />}

      <div className="main-col">
        <header className="topbar">
          <button className="btn btn--ghost btn--icon topbar-menu" onClick={() => setOpen(true)} aria-label="Open navigation">
            <Menu />
          </button>
          <Breadcrumbs />
          <button className="topbar-search" onClick={() => setDialog("palette")} aria-label="Search and commands">
            <Search aria-hidden />
            <span>Search projects, pages, commands…</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="topbar-actions">
            <button className="btn btn--primary btn--sm topbar-scan" onClick={() => setDialog("scan")}>
              <Plus /> <span>New scan</span>
            </button>
            <UserMenu onShortcuts={() => setDialog("keys")} />
          </div>
        </header>
        <main id="main" className="main" tabIndex={-1}>
          <div key={loc.pathname} className="page">
            <Suspense fallback={<Skeleton h={220} />}>
              <Outlet />
            </Suspense>
          </div>
        </main>
      </div>
      {dialog === "palette" && <CommandPalette onClose={() => setDialog(null)} />}
      {dialog === "scan" && <NewScanModal onClose={() => setDialog(null)} />}
      {dialog === "keys" && <ShortcutsModal onClose={() => setDialog(null)} />}
    </div>
  );
}
