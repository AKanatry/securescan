import { ChevronDown, Keyboard, LogOut, Monitor, Moon, Sun } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useAuth } from "@/context/auth";
import { useTheme, type ThemeChoice } from "@/context/theme";

const THEMES: { id: ThemeChoice; label: string; icon: typeof Sun }[] = [
  { id: "system", label: "System", icon: Monitor },
  { id: "light", label: "Light", icon: Sun },
  { id: "dark", label: "Dark", icon: Moon },
];

export function UserMenu({ onShortcuts }: { onShortcuts: () => void }) {
  const { user, logout } = useAuth();
  const { choice, setChoice } = useTheme();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const initial = (user?.display_name || user?.email || "?").slice(0, 1).toUpperCase();

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        root.current?.querySelector<HTMLElement>("button")?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div className="usermenu" ref={root}>
      <button
        className="usermenu-trigger"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Account menu for ${user?.display_name ?? "you"}`}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="avatar" aria-hidden>
          {initial}
        </span>
        <span className="usermenu-name truncate">{user?.display_name}</span>
        <ChevronDown className="usermenu-chev" aria-hidden />
      </button>
      {open && (
        <div className="menu" role="menu" aria-label="Account">
          <div className="menu-head">
            <strong className="truncate">{user?.display_name}</strong>
            <span className="muted truncate">{user?.email}</span>
            {user?.role === "admin" && <span className="badge badge--accent badge--plain">Administrator</span>}
          </div>
          <div className="menu-section" role="group" aria-label="Theme">
            <span className="menu-label">Theme</span>
            <div className="segmented">
              {THEMES.map((t) => (
                <button key={t.id} aria-pressed={choice === t.id} onClick={() => setChoice(t.id)} aria-label={`${t.label} theme`} title={`${t.label} theme`}>
                  <t.icon />
                </button>
              ))}
            </div>
          </div>
          <button className="menu-item" role="menuitem" onClick={() => { setOpen(false); onShortcuts(); }}>
            <Keyboard aria-hidden /> Keyboard shortcuts <kbd>?</kbd>
          </button>
          <button className="menu-item menu-item--danger" role="menuitem" onClick={() => void logout()}>
            <LogOut aria-hidden /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}
