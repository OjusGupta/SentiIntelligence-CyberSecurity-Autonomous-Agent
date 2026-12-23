import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ArrowRight, FlaskConical, Loader2, Send } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { analyzeAlert } from "@/services/api/alerts";
import type { AlertRequest, SeverityLevel } from "@/types/sentinelx";
import { SYNTHETIC_ALERT_PRESETS } from "@/utils/syntheticAlerts";
import { cn } from "@/utils/cn";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorBanner,
  SeverityBadge,
  StatusPill,
} from "@/components/ui/primitives";

const INITIAL_FORM = {
  alert_id: "",
  source: "",
  timestamp: new Date().toISOString(),
  severity: "medium" as SeverityLevel,
  title: "",
  description: "",
  source_ip: "",
  destination_ip: "",
  hostname: "",
  raw_event: "",
};

const SEV_BUTTON_STYLES: Record<SeverityLevel, string> = {
  low: "border-[#20e3a2]/50 bg-[#20e3a2]/15 text-[#6ff2c5] shadow-[0_0_16px_rgba(32,227,162,0.18)]",
  medium: "border-[#ffb547]/50 bg-[#ffb547]/15 text-[#ffd084] shadow-[0_0_16px_rgba(255,181,71,0.18)]",
  high: "border-[#ff8c3a]/55 bg-[#ff8c3a]/18 text-[#ffb47a] shadow-[0_0_16px_rgba(255,140,58,0.2)]",
  critical: "border-[#ff4567]/60 bg-[#ff4567]/18 text-[#ff8fa3] shadow-[0_0_18px_rgba(255,69,103,0.24)]",
};

const INPUT_CLASS =
  "w-full rounded-xl border border-line bg-[#03050b]/75 px-3.5 py-2.5 text-sm text-ink placeholder:text-ink-dim transition-colors focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/40";

export function AlertsPage() {
  const navigate = useNavigate();
  const { addAnalysis, activeAnalysis } = useAnalysis();
  const [form, setForm] = useState(INITIAL_FORM);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadedPresetLabel, setLoadedPresetLabel] = useState<string | null>(null);

  function updateField<K extends keyof typeof INITIAL_FORM>(key: K, value: (typeof INITIAL_FORM)[K]) {
    setLoadedPresetLabel(null);
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  function loadPreset(presetId: string) {
    const preset = SYNTHETIC_ALERT_PRESETS.find((item) => item.id === presetId);
    if (!preset) return;
    setError(null);
    setLoadedPresetLabel(`${preset.label} (${preset.file})`);
    setForm({
      alert_id: preset.payload.alert_id,
      source: preset.payload.source,
      timestamp: preset.payload.timestamp,
      severity: preset.payload.severity,
      title: preset.payload.title,
      description: preset.payload.description,
      source_ip: preset.payload.source_ip ?? "",
      destination_ip: preset.payload.destination_ip ?? "",
      hostname: preset.payload.hostname ?? "",
      raw_event: preset.payload.raw_event ? JSON.stringify(preset.payload.raw_event, null, 2) : "",
    });
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    if (!form.alert_id.trim() || !form.source.trim() || !form.title.trim() || !form.description.trim()) {
      setError("Alert ID, Source, Title, and Description are required and cannot be blank.");
      return;
    }

    let parsedRawEvent: Record<string, unknown> | null = null;
    if (form.raw_event.trim()) {
      try {
        const parsed: unknown = JSON.parse(form.raw_event);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          setError("raw_event must be a valid JSON object.");
          return;
        }
        parsedRawEvent = parsed as Record<string, unknown>;
      } catch {
        setError("raw_event contains invalid JSON syntax.");
        return;
      }
    }

    const payload: AlertRequest = {
      alert_id: form.alert_id,
      source: form.source,
      timestamp: form.timestamp,
      severity: form.severity,
      title: form.title,
      description: form.description,
      source_ip: form.source_ip.trim() || null,
      destination_ip: form.destination_ip.trim() || null,
      hostname: form.hostname.trim() || null,
      raw_event: parsedRawEvent,
    };

    setSubmitting(true);
    try {
      const result = await analyzeAlert(payload);
      addAnalysis(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze alert.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid gap-5 xl:grid-cols-5">
      <Card className="xl:col-span-3">
        <CardHeader>
          <CardTitle>Incident Intake Console</CardTitle>
          <span className="font-mono text-[10px] uppercase tracking-wider text-accent">
            POST /api/v1/alerts/analyze
          </span>
        </CardHeader>
        <CardContent className="space-y-5">
          {/* Synthetic sample input loader */}
          <div className="rounded-xl border border-dashed border-accent/35 bg-gradient-to-r from-[#00e5ff]/8 to-[#9b5cff]/6 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-accent">
                <FlaskConical className="h-3.5 w-3.5" />
                <span>Synthetic Test Fixtures (Not Live Incidents)</span>
              </div>
              <Badge>data/test_alerts/*.json</Badge>
            </div>
            <div className="mt-2.5 flex flex-wrap gap-2">
              {SYNTHETIC_ALERT_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => loadPreset(preset.id)}
                  className="rounded-lg border border-line bg-navy/85 px-2.5 py-1.5 text-[11px] font-medium text-ink-muted transition-all hover:border-accent/50 hover:bg-accent/10 hover:text-cyan-100"
                >
                  {preset.label}
                </button>
              ))}
            </div>
            {loadedPresetLabel ? (
              <p className="mt-2 font-mono text-[10px] text-ink-dim">
                Loaded fixture: {loadedPresetLabel} — review and submit manually
              </p>
            ) : null}
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            {error ? <ErrorBanner title="Validation / API Error" message={error} /> : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <label className="space-y-1.5 text-xs">
                <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                  Alert ID *
                </span>
                <input
                  required
                  value={form.alert_id}
                  onChange={(e) => updateField("alert_id", e.target.value)}
                  placeholder="e.g. ALT-1001"
                  className={cn(INPUT_CLASS, "font-mono text-xs")}
                />
              </label>

              <label className="space-y-1.5 text-xs">
                <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                  Source *
                </span>
                <input
                  required
                  value={form.source}
                  onChange={(e) => updateField("source", e.target.value)}
                  placeholder="e.g. CrowdStrike Falcon"
                  className={INPUT_CLASS}
                />
              </label>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5 text-xs">
                <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                  Severity *
                </span>
                <div className="grid grid-cols-4 gap-2">
                  {(["low", "medium", "high", "critical"] as const).map((level) => (
                    <button
                      key={level}
                      type="button"
                      onClick={() => updateField("severity", level)}
                      className={cn(
                        "rounded-lg border py-2 font-mono text-[10px] font-semibold uppercase tracking-wider transition-all",
                        form.severity === level
                          ? SEV_BUTTON_STYLES[level]
                          : "border-line bg-navy/60 text-ink-dim hover:border-line hover:text-ink-muted"
                      )}
                    >
                      {level}
                    </button>
                  ))}
                </div>
              </div>

              <label className="space-y-1.5 text-xs">
                <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                  Timestamp (ISO-8601) *
                </span>
                <input
                  required
                  value={form.timestamp}
                  onChange={(e) => updateField("timestamp", e.target.value)}
                  className={cn(INPUT_CLASS, "font-mono text-xs")}
                />
              </label>
            </div>

            <label className="block space-y-1.5 text-xs">
              <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                Title *
              </span>
              <input
                required
                value={form.title}
                onChange={(e) => updateField("title", e.target.value)}
                placeholder="Concise summary of the security alert"
                className={INPUT_CLASS}
              />
            </label>

            <label className="block space-y-1.5 text-xs">
              <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                Description *
              </span>
              <textarea
                required
                rows={3}
                value={form.description}
                onChange={(e) => updateField("description", e.target.value)}
                placeholder="Observed security activity details"
                className={INPUT_CLASS}
              />
            </label>

            <div className="border-t border-line-subtle pt-4">
              <div className="mb-3 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-ink-dim">
                Optional Telemetry Fields
              </div>
              <div className="grid gap-4 sm:grid-cols-3">
                <label className="space-y-1.5 text-xs">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                    Source IP
                  </span>
                  <input
                    value={form.source_ip}
                    onChange={(e) => updateField("source_ip", e.target.value)}
                    placeholder="Optional"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                    Destination IP
                  </span>
                  <input
                    value={form.destination_ip}
                    onChange={(e) => updateField("destination_ip", e.target.value)}
                    placeholder="Optional"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                    Hostname
                  </span>
                  <input
                    value={form.hostname}
                    onChange={(e) => updateField("hostname", e.target.value)}
                    placeholder="Optional"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
              </div>
            </div>

            <label className="block space-y-1.5 text-xs">
              <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                Raw Event JSON (optional)
              </span>
              <textarea
                rows={5}
                value={form.raw_event}
                onChange={(e) => updateField("raw_event", e.target.value)}
                placeholder='{"event_type": "authentication_failure", "failed_attempts": 8}'
                className={cn(INPUT_CLASS, "font-mono text-xs")}
              />
            </label>

            <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setForm({ ...INITIAL_FORM, timestamp: new Date().toISOString() });
                  setLoadedPresetLabel(null);
                  setError(null);
                }}
              >
                Reset
              </Button>
              <Button type="submit" disabled={submitting}>
                {submitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Executing Pipeline…
                  </>
                ) : (
                  <>
                    <Send className="h-4 w-4" />
                    Run Analysis Workflow
                  </>
                )}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card className="xl:col-span-2">
        <CardHeader>
          <CardTitle>Analysis Output</CardTitle>
          {activeAnalysis ? <StatusPill status={activeAnalysis.workflow_status} /> : null}
        </CardHeader>
        <CardContent>
          {!activeAnalysis ? (
            <p className="text-xs leading-relaxed text-ink-muted">
              Submit an alert payload to invoke the live FastAPI + LangGraph supervisor workflow. Results sync instantly across every command-center workspace.
            </p>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-sm font-semibold text-accent">
                  {activeAnalysis.alert_id}
                </span>
                <SeverityBadge severity={activeAnalysis.triage.assessed_severity} />
              </div>
              <p className="leading-relaxed text-ink-muted">{activeAnalysis.triage.explanation}</p>
              <div className="grid grid-cols-2 gap-3 rounded-xl border border-line bg-[#03050b]/60 p-3.5">
                <div>
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Category</span>
                  <div className="mt-1 font-medium capitalize text-ink">
                    {activeAnalysis.triage.category}
                  </div>
                </div>
                <div>
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Risk Score</span>
                  <div className="mt-1 font-mono font-semibold text-accent">
                    {activeAnalysis.risk_assessment
                      ? `${activeAnalysis.risk_assessment.score}/100 (${activeAnalysis.risk_assessment.classification})`
                      : "—"}
                  </div>
                </div>
                <div>
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Findings</span>
                  <div className="mt-1 font-mono text-ink">{activeAnalysis.findings.length}</div>
                </div>
                <div>
                  <span className="font-mono text-[10px] uppercase text-ink-dim">IOCs</span>
                  <div className="mt-1 font-mono text-ink">
                    {activeAnalysis.extracted_iocs.length}
                  </div>
                </div>
              </div>

              <div className="flex flex-col gap-2.5 pt-1">
                <Button size="sm" onClick={() => navigate("/agents")}>
                  Open AI Agent Graph
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
                <div className="grid grid-cols-2 gap-2">
                  <Link to="/investigation">
                    <Button size="sm" variant="secondary" className="w-full">
                      Investigation
                    </Button>
                  </Link>
                  <Link to="/risk">
                    <Button size="sm" variant="secondary" className="w-full">
                      Risk &amp; Response
                    </Button>
                  </Link>
                </div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
