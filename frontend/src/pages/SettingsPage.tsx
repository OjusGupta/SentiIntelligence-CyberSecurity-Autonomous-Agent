import { useState, type FormEvent } from "react";
import { RefreshCw, Save, Trash2 } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { getApiBaseUrl, setApiBaseUrl } from "@/services/api/client";
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorBanner,
  StatusPill,
} from "@/components/ui/primitives";

export function SettingsPage() {
  const { health, healthStatus, healthError, refreshHealth, analyses, clearSession, activeAnalysis } =
    useAnalysis();
  const [urlInput, setUrlInput] = useState(getApiBaseUrl());
  const [savedMessage, setSavedMessage] = useState<string | null>(null);

  function handleSave(e: FormEvent) {
    e.preventDefault();
    setApiBaseUrl(urlInput);
    setSavedMessage("API base URL updated. Re-checking backend health…");
    void refreshHealth();
    window.setTimeout(() => setSavedMessage(null), 3000);
  }

  return (
    <div className="max-w-3xl space-y-5">
      <Card>
        <CardHeader>
          <CardTitle>Backend API Diagnostics</CardTitle>
          <StatusPill
            status={
              healthStatus === "online"
                ? "ok"
                : healthStatus === "checking"
                  ? "running"
                  : "unavailable"
            }
          />
        </CardHeader>
        <CardContent className="space-y-4">
          {healthError ? (
            <ErrorBanner
              title="Connection Issue"
              message={healthError}
              onRetry={() => void refreshHealth()}
            />
          ) : null}

          <form onSubmit={handleSave} className="space-y-3">
            <label className="block space-y-1.5 text-xs">
              <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                FastAPI Base URL
              </span>
              <input
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="http://127.0.0.1:8000"
                className="w-full rounded-xl border border-line bg-[#03050b]/75 px-3.5 py-2.5 font-mono text-xs text-ink focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/40"
              />
            </label>
            <div className="flex flex-wrap items-center gap-2.5">
              <Button type="submit" size="sm">
                <Save className="h-3.5 w-3.5" />
                Save &amp; Test Connection
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => void refreshHealth()}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Check Health
              </Button>
            </div>
            {savedMessage ? <p className="text-xs text-[#6ff2c5]">{savedMessage}</p> : null}
          </form>

          {health ? (
            <div className="grid grid-cols-3 gap-3 rounded-xl border border-line-subtle bg-[#03050b]/60 p-3.5 text-xs">
              <div>
                <span className="font-mono text-[10px] uppercase text-ink-dim">Service</span>
                <div className="mt-1 font-medium text-ink">{health.service}</div>
              </div>
              <div>
                <span className="font-mono text-[10px] uppercase text-ink-dim">Version</span>
                <div className="mt-1 font-mono text-ice">{health.version}</div>
              </div>
              <div>
                <span className="font-mono text-[10px] uppercase text-ink-dim">Status</span>
                <div className="mt-1 font-mono text-[#20e3a2]">{health.status}</div>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Browser Session Memory</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center justify-between gap-4 text-xs">
          <p className="text-ink-muted">
            {analyses.length} alert analysis result(s) held in memory for this tab. Refreshing clears all session state until database persistence is implemented.
          </p>
          <Button
            variant="danger"
            size="sm"
            disabled={analyses.length === 0}
            onClick={clearSession}
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear Session
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Security &amp; Threat Intel Guardrails</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs leading-relaxed text-ink-muted">
          <p>No API keys or secrets are stored in frontend code or exposed by backend endpoints.</p>
          <p>
            Last observed server threat intelligence state:{" "}
            <span className="font-mono text-accent">
              {activeAnalysis
                ? `${activeAnalysis.threat_intelligence.provider} (${
                    activeAnalysis.threat_intelligence.enabled ? "enabled" : "disabled"
                  })`
                : "Submit an alert to inspect"}
            </span>
          </p>
          <p>
            All consequential defensive recommendations remain strictly{" "}
            <span className="font-mono text-ice">not_executed</span> and require explicit human
            approval.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
