import { NavLink } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Cpu,
  LayoutDashboard,
  Radar,
  Search,
  Settings,
  X,
} from "lucide-react";
import { cn } from "@/utils/cn";

export const NAV_ITEMS = [
  { to: "/", label: "Command Center", icon: LayoutDashboard },
  { to: "/alerts", label: "Incident Intake", icon: AlertTriangle },
  { to: "/investigation", label: "Investigation", icon: Search },
  { to: "/intelligence", label: "Threat Intel", icon: Radar },
  { to: "/agents", label: "AI Agent Ops", icon: Cpu },
  { to: "/risk", label: "Risk & Response", icon: Activity },
  { to: "/settings", label: "Settings", icon: Settings },
] as const;

export function SentinelShieldMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 36 36" aria-hidden="true" className="shrink-0">
      <path
        d="M18 3L5.5 7.8v9.1c0 8 5.4 15.2 12.5 17.1 7.1-1.9 12.5-9.1 12.5-17.1V7.8L18 3z"
        fill="rgba(79,216,245,0.08)"
        stroke="#4FD8F5"
        strokeWidth="1.6"
      />
      <path
        d="M18 9.5l-6.5 2.7v4.7c0 4.4 2.8 8.3 6.5 9.6 3.7-1.3 6.5-5.2 6.5-9.6v-4.7L18 9.5z"
        fill="rgba(139,124,246,0.12)"
        stroke="#8B7CF6"
        strokeWidth="1"
      />
      <circle cx="18" cy="17.5" r="2.2" fill="#4FD8F5" />
    </svg>
  );
}

interface SidebarProps {
  open: boolean;
  onClose: () => void;
}

export function Sidebar({ open, onClose }: SidebarProps) {
  return (
    <>
      {open ? (
        <div
          className="fixed inset-0 z-30 bg-black/70 backdrop-blur-xs lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      ) : null}

      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-line bg-panel transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0",
          open ? "translate-x-0" : "-translate-x-full"
        )}
      >
        {/* Brand */}
        <div className="flex h-16 items-center justify-between border-b border-line-subtle px-5">
          <div className="flex items-center gap-2.5">
            <SentinelShieldMark size={28} />
            <div>
              <div className="text-sm font-semibold tracking-tight text-ink">SentinelX</div>
              <div className="text-xs text-ink-muted">Security operations</div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-ink-muted hover:bg-raised hover:text-ink lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Nav */}
        <nav aria-label="Primary workspaces" className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              onClick={onClose}
              className={({ isActive }) =>
                cn(
                  "relative flex items-center gap-3 rounded-lg px-3 py-2 text-[13px] font-medium transition-colors",
                  isActive
                    ? "bg-raised text-ink shadow-[inset_0_1px_0_rgba(230,237,247,0.08)]"
                    : "text-ink-muted hover:bg-raised/60 hover:text-ink"
                )
              }
            >
              {({ isActive }) => (
                <>
                  {isActive ? (
                    <span
                      className="absolute bottom-2 left-0 top-2 w-0.5 rounded-full bg-accent shadow-[0_0_8px_#4FD8F5]"
                      aria-hidden="true"
                    />
                  ) : null}
                  <Icon
                    className={cn(
                      "h-4 w-4 shrink-0",
                      isActive ? "text-accent" : "text-ink-muted"
                    )}
                  />
                  <span className="truncate">{label}</span>
                </>
              )}
            </NavLink>
          ))}
        </nav>

        {/* Footer note */}
        <div className="border-t border-line-subtle px-4 py-3.5 text-xs text-ink-muted">
          <div className="font-medium text-ink">Defensive mode</div>
          <p className="mt-0.5 text-xs leading-snug text-ink-dim">
            Human approval required. Session memory only.
          </p>
        </div>
      </aside>
    </>
  );
}
