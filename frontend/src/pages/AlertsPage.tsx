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
  low: "border-[#2BD999]/50 bg-[#2BD999]/14 text-[#73E5BA]",
  medium: "border-[#F5B14C]/50 bg-[#F5B14C]/14 text-[#F8CE88]",
  high: "border-[#F58A42]/50 bg-[#F58A42]/14 text-[#F8B07C]",
  critical: "border-[#FF5470]/55 bg-[#FF5470]/14 text-[#FF8DA1]",
};

const INPUT_CLASS =
  "w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-dim transition-colors focus:border-accent focus:outline-none";

export function AlertsPage() {
  const navigate = useNavigate();
  const { addAnalysis, activeAnalysis, activeRun } = useAnalysis();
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
      setError("Alert ID, source, title, and description are required and cannot be blank.");
      return;
    }

    let parsedRawEvent: Record<string, unknown> | null = null;
    if (form.raw_event.trim()) {
      try {
        const parsed: unknown = JSON.parse(form.raw_event);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          setError("Raw event must be a valid JSON object.");
          return;
        }
        parsedRawEvent = parsed as Record<string, unknown>;
      } catch {
        setError("Raw event contains invalid JSON syntax.");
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
    <div className="grid gap-6 xl:grid-cols-12">
      <Card className="xl:col-span-7">
        <CardHeader>
          <CardTitle>Alert intake form</CardTitle>
          <span className="font-mono text-xs text-ink-muted">POST /api/v1/alerts/analyze</span>
        </CardHeader>
        <CardContent className="space-y-5">
          {/* Synthetic sample fixture loader */}
          <div className="rounded-xl border border-dashed border-line bg-raised/50 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-medium text-accent">
                <FlaskConical className="h-3.5 w-3.5" />
                <span>Synthetic test fixtures (not live incidents)</span>
              </div>
              <Badge className="font-mono">data/test_alerts/*.json</Badge>
            </div>
            <div className="mt-2.5 flex flex-wrap gap-2">
              {SYNTHETIC_ALERT_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => loadPreset(preset.id)}
                  className="rounded-lg border border-line bg-panel px-2.5 py-1.5 text-xs text-ink-muted transition-colors hover:border-accent/45 hover:text-ink"
                >
                  {preset.label}
                </button>
              ))}
            </div>
            {loadedPresetLabel ? (
              <p className="mt-2 font-mono text-xs text-ink-dim">
                Loaded sample: {loadedPresetLabel}
              </p>
            ) : null}
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-5">
            {error ? <ErrorBanner title="Validation or API error" message={error} /> : null}

            {/* Group 1: Identity */}
            <fieldset className="space-y-3">
              <legend className="text-xs font-semibold text-ink">Alert identity</legend>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Alert ID *</span>
                  <input
                    required
                    value={form.alert_id}
                    onChange={(e) => updateField("alert_id", e.target.value)}
                    placeholder="e.g. ALT-1001"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>

                <label className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Source *</span>
                  <input
                    required
                    value={form.source}
                    onChange={(e) => updateField("source", e.target.value)}
                    placeholder="e.g. CrowdStrike Falcon"
                    className={INPUT_CLASS}
                  />
                </label>
              </div>
            </fieldset>

            {/* Group 2: Severity & Timing */}
            <fieldset className="space-y-3 border-t border-line-subtle pt-4">
              <legend className="text-xs font-semibold text-ink">Severity and timing</legend>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Original severity *</span>
                  <div className="grid grid-cols-4 gap-2">
                    {(["low", "medium", "high", "critical"] as const).map((level) => (
                      <button
                        key={level}
                        type="button"
                        onClick={() => updateField("severity", level)}
                        className={cn(
                          "rounded-lg border py-2 text-xs font-medium capitalize transition-colors",
                          form.severity === level
                            ? SEV_BUTTON_STYLES[level]
                            : "border-line bg-canvas text-ink-muted hover:text-ink"
                        )}
                      >
                        {level}
                      </button>
                    ))}
                  </div>
                </div>

                <label className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Timestamp (ISO-8601) *</span>
                  <input
                    required
                    value={form.timestamp}
                    onChange={(e) => updateField("timestamp", e.target.value)}
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
              </div>

              <label className="block space-y-1.5 text-xs">
                <span className="text-ink-muted">Title *</span>
                <input
                  required
                  value={form.title}
                  onChange={(e) => updateField("title", e.target.value)}
                  placeholder="Concise summary of the alert"
                  className={INPUT_CLASS}
                />
              </label>

              <label className="block space-y-1.5 text-xs">
                <span className="text-ink-muted">Description *</span>
                <textarea
                  required
                  rows={3}
                  value={form.description}
                  onChange={(e) => updateField("description", e.target.value)}
                  placeholder="Observed security activity details"
                  className={INPUT_CLASS}
                />
              </label>
            </fieldset>

            {/* Group 3: Optional telemetry */}
            <fieldset className="space-y-3 border-t border-line-subtle pt-4">
              <legend className="text-xs font-semibold text-ink">Optional telemetry</legend>
              <div className="grid gap-4 sm:grid-cols-3">
                <label className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Source IP</span>
                  <input
                    value={form.source_ip}
                    onChange={(e) => updateField("source_ip", e.target.value)}
                    placeholder="Optional"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Destination IP</span>
                  <input
                    value={form.destination_ip}
                    onChange={(e) => updateField("destination_ip", e.target.value)}
                    placeholder="Optional"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="text-ink-muted">Hostname</span>
                  <input
                    value={form.hostname}
                    onChange={(e) => updateField("hostname", e.target.value)}
                    placeholder="Optional"
                    className={cn(INPUT_CLASS, "font-mono text-xs")}
                  />
                </label>
              </div>
            </fieldset>

            {/* Group 4: Raw JSON */}
            <fieldset className="space-y-2 border-t border-line-subtle pt-4">
              <legend className="text-xs font-semibold text-ink">Raw event payload</legend>
              <textarea
                rows={5}
                value={form.raw_event}
                onChange={(e) => updateField("raw_event", e.target.value)}
                placeholder='{"event_type": "authentication_failure", "failed_attempts": 8}'
                className={cn(INPUT_CLASS, "font-mono text-xs")}
              />
            </fieldset>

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
                    Analyzing…
                  </>
                ) : (
                  <>
                    <Send className="h-4 w-4" />
                    Run analysis workflow
                  </>
                )}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {/* Report-style analysis output panel */}
      <Card className="xl:col-span-5">
        <CardHeader>
          <CardTitle>Analysis report</CardTitle>
          {activeAnalysis ? <StatusPill status={activeAnalysis.workflow_status} /> : null}
        </CardHeader>
        <CardContent>
          {!activeAnalysis ? (
            <p className="text-xs leading-relaxed text-ink-muted">
              Submit an alert payload to generate a structured analysis report covering normalization, triage, investigation, IOC validation, orchestration trace, and risk scoring.
            </p>
          ) : (
            <article className="space-y-5 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line-subtle pb-4">
                <div>
                  <div className="font-mono text-sm font-semibold text-accent">
                    {activeAnalysis.alert_id}
                    {activeRun?.isRerun ? ` · Re-run ${activeRun.alertRunNumber}` : ""}
                  </div>
                  <h4 className="mt-1 text-sm font-medium text-ink">
                    {activeAnalysis.normalized_alert.title}
                  </h4>
                </div>
                {activeAnalysis.risk_assessment ? (
                  <SeverityBadge severity={activeAnalysis.risk_assessment.classification} />
                ) : null}
              </div>

              <div className="grid grid-cols-2 gap-3 rounded-lg border border-line-subtle bg-canvas p-3.5">
                <div>
                  <span className="text-ink-muted">Original severity</span>
                  <div className="mt-1 font-medium capitalize text-ink">
                    {activeAnalysis.triage.original_severity}
                  </div>
                </div>
                <div>
                  <span className="text-ink-muted">Triage severity</span>
                  <div className="mt-1 font-medium capitalize text-ink">
                    {activeAnalysis.triage.assessed_severity}
                  </div>
                </div>
                <div>
                  <span className="text-ink-muted">Risk score</span>
                  <div className="mt-1 font-mono font-semibold text-ink">
                    {activeAnalysis.risk_assessment
                      ? `${activeAnalysis.risk_assessment.score}/100`
                      : "—"}
                  </div>
                </div>
                <div>
                  <span className="text-ink-muted">Confidence</span>
                  <div className="mt-1 font-medium capitalize text-ink">
                    {activeAnalysis.risk_assessment
                      ? `${activeAnalysis.risk_assessment.confidence_level} (${activeAnalysis.risk_assessment.confidence})`
                      : "—"}
                  </div>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="font-semibold text-ink">Triage summary</div>
                <p className="leading-relaxed text-ink-muted">{activeAnalysis.triage.explanation}</p>
              </div>

              <div className="space-y-1.5">
                <div className="font-semibold text-ink">Investigation summary</div>
                <p className="leading-relaxed text-ink-muted">
                  {activeAnalysis.investigation.summary}
                </p>
              </div>

              <div className="grid grid-cols-3 gap-3 border-t border-line-subtle pt-4">
                <div>
                  <span className="text-ink-muted">Findings</span>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
                    {activeAnalysis.findings.length}
                  </div>
                </div>
                <div>
                  <span className="text-ink-muted">IOCs</span>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
                    {activeAnalysis.extracted_iocs.length}
                  </div>
                </div>
                <div>
                  <span className="text-ink-muted">Approvals</span>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
                    {activeAnalysis.approval_records.length}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 border-t border-line-subtle pt-4">
                <Button size="sm" variant="secondary" onClick={() => navigate("/agents")}>
                  Agent trace
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
                <Link to="/investigation">
                  <Button size="sm" variant="secondary">
                    Evidence
                  </Button>
                </Link>
                <Link to="/risk">
                  <Button size="sm" variant="secondary">
                    Risk &amp; response
                  </Button>
                </Link>
              </div>
            </article>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
