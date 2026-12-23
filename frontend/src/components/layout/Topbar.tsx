import { Menu, RefreshCw } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { Badge, Button, StatusPill } from "@/components/ui/primitives";

interface TopbarProps {
  title: string;
  subtitle?: string;
  onMenuClick: () => void;
}

export function Topbar({ title, subtitle, onMenuClick }: TopbarProps) {
  const { health, healthStatus, refreshHealth, activeRun } = useAnalysis();

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-line bg-canvas px-4 sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          onClick={onMenuClick}
          className="rounded-lg border border-line bg-panel p-2 text-ink-muted hover:text-ink lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="min-w-0">
          <h1 className="truncate text-base font-semibold tracking-tight text-ink">{title}</h1>
          {subtitle ? (
            <p className="hidden truncate text-xs text-ink-muted sm:block">{subtitle}</p>
          ) : null}
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-2.5">
        {activeRun ? (
          <Badge className="hidden font-mono text-xs text-accent sm:inline-flex">
            {activeRun.analysis.alert_id}
            {activeRun.isRerun ? ` · Run ${activeRun.alertRunNumber}` : ""}
          </Badge>
        ) : null}

        <StatusPill
          status={
            healthStatus === "online"
              ? "ok"
              : healthStatus === "checking"
                ? "running"
                : "unavailable"
          }
          label={
            healthStatus === "online"
              ? `Online${health?.version ? ` v${health.version}` : ""}`
              : healthStatus === "checking"
                ? "Checking"
                : "Offline"
          }
        />

        <Button
          variant="ghost"
          size="sm"
          onClick={() => void refreshHealth()}
          aria-label="Refresh backend health"
          title="Refresh backend health"
          className="h-8 w-8 p-0"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${healthStatus === "checking" ? "animate-spin" : ""}`}
          />
        </Button>
      </div>
    </header>
  );
}
