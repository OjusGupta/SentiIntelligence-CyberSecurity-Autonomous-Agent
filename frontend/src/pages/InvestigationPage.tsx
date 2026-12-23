import { useState } from "react";
import { AlertCircle, Search } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import type { EvidenceCategory, EvidenceStance } from "@/types/sentinelx";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
} from "@/components/ui/primitives";
import { cn } from "@/utils/cn";

const STANCE_STYLES: Record<EvidenceStance, string> = {
  supporting: "border-[#ff8c3a]/45 bg-[#ff8c3a]/15 text-[#ffb47a]",
  conflicting: "border-[#20e3a2]/45 bg-[#20e3a2]/15 text-[#6ff2c5]",
  neutral: "border-slate-500/40 bg-slate-500/12 text-slate-300",
};

function splitFactAndHypothesis(reasoning: string): { fact: string; hypothesis: string | null } {
  const marker = "Hypothesis:";
  const idx = reasoning.indexOf(marker);
  if (idx === -1) return { fact: reasoning, hypothesis: null };
  return {
    fact: reasoning.slice(0, idx).trim(),
    hypothesis: reasoning.slice(idx + marker.length).trim(),
  };
}

export function InvestigationPage() {
  const { activeAnalysis } = useAnalysis();
  const [stanceFilter, setStanceFilter] = useState<"all" | EvidenceStance>("all");
  const [categoryFilter, setCategoryFilter] = useState<"all" | EvidenceCategory>("all");

  if (!activeAnalysis) {
    return (
      <EmptyState
        icon={<Search className="h-5 w-5" />}
        title="No active investigation"
        description="Analyze an alert in Incident Intake to inspect structured findings, observed facts, hypotheses, missing telemetry, and correlated evidence."
      />
    );
  }

  const filteredEvidence = activeAnalysis.correlated_evidence.filter((ev) => {
    if (stanceFilter !== "all" && ev.stance !== stanceFilter) return false;
    if (categoryFilter !== "all" && ev.evidence_category !== categoryFilter) return false;
    return true;
  });

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader>
          <CardTitle>Investigation Summary</CardTitle>
          <Badge className="font-mono text-accent">{activeAnalysis.alert_id}</Badge>
        </CardHeader>
        <CardContent className="space-y-3.5">
          <p className="text-sm text-ink">{activeAnalysis.investigation.summary}</p>
          {activeAnalysis.investigation.missing_information.length > 0 ? (
            <div className="rounded-xl border border-[#ffb547]/35 bg-[#ffb547]/10 p-3.5 text-xs text-[#ffe0a8]">
              <div className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider">
                <AlertCircle className="h-3.5 w-3.5 text-[#ffb547]" />
                <span>Missing Information / Telemetry</span>
              </div>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-[#ffe0a8]/85">
                {activeAnalysis.investigation.missing_information.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Findings — Observed Fact vs Hypothesis Layers</CardTitle>
          <Badge>{activeAnalysis.findings.length} finding(s)</Badge>
        </CardHeader>
        <CardContent className="space-y-4">
          {activeAnalysis.findings.map((finding) => {
            const { fact, hypothesis } = splitFactAndHypothesis(finding.reasoning);
            return (
              <div
                key={`${finding.finding_type}-${finding.description}`}
                className="rounded-2xl border border-line bg-[#03050b]/65 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-accent">
                    {finding.finding_type}
                  </span>
                  <Badge className="border-accent/25 text-ice">
                    Evidence support: {Math.round(finding.confidence * 100)}%
                  </Badge>
                </div>
                <p className="mt-2 text-sm font-medium text-ink">{finding.description}</p>

                <div className="mt-3.5 grid gap-3 md:grid-cols-2">
                  <div className="rounded-xl border border-[#00e5ff]/30 bg-gradient-to-br from-[#00e5ff]/10 to-transparent p-3.5">
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[#00e5ff]">
                      Observed Fact
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">{fact}</p>
                  </div>
                  <div className="rounded-xl border border-[#9b5cff]/35 bg-gradient-to-br from-[#9b5cff]/12 to-transparent p-3.5">
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[#c5a3ff]">
                      Hypothesis (Unconfirmed)
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
                      {hypothesis ?? "No separate hypothesis recorded."}
                    </p>
                  </div>
                </div>
              </div>
            );
          })}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-wrap">
          <div className="flex items-center gap-2">
            <CardTitle>Correlated Evidence Matrix</CardTitle>
            <Badge>
              {filteredEvidence.length} / {activeAnalysis.correlated_evidence.length}
            </Badge>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={stanceFilter}
              onChange={(e) => setStanceFilter(e.target.value as "all" | EvidenceStance)}
              className="rounded-lg border border-line bg-[#03050b]/80 px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
            >
              <option value="all">All stances</option>
              <option value="supporting">Supporting</option>
              <option value="conflicting">Conflicting</option>
              <option value="neutral">Neutral</option>
            </select>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as "all" | EvidenceCategory)}
              className="rounded-lg border border-line bg-[#03050b]/80 px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
            >
              <option value="all">All categories</option>
              <option value="fact">Fact</option>
              <option value="hypothesis">Hypothesis</option>
              <option value="context">Context</option>
              <option value="unavailable">Unavailable</option>
            </select>
          </div>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-line-subtle font-mono text-[10px] uppercase tracking-wider text-ink-dim">
                <th className="pb-2.5 pr-4 font-medium">ID</th>
                <th className="pb-2.5 pr-4 font-medium">Category</th>
                <th className="pb-2.5 pr-4 font-medium">Stance</th>
                <th className="pb-2.5 pr-4 font-medium">Source Agent</th>
                <th className="pb-2.5 pr-4 font-medium">Reference</th>
                <th className="pb-2.5 font-medium">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle">
              {filteredEvidence.map((ev) => (
                <tr key={ev.evidence_id} className="transition-colors hover:bg-accent/5">
                  <td className="py-3 pr-4 font-mono text-accent">{ev.evidence_id}</td>
                  <td className="py-3 pr-4 capitalize text-ink">{ev.evidence_category}</td>
                  <td className="py-3 pr-4">
                    <span
                      className={cn(
                        "inline-flex rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider",
                        STANCE_STYLES[ev.stance]
                      )}
                    >
                      {ev.stance}
                    </span>
                  </td>
                  <td className="py-3 pr-4 font-mono text-ink-muted">{ev.source_agent}</td>
                  <td className="py-3 pr-4 font-mono text-[11px] text-ink-dim">
                    {ev.source_reference}
                  </td>
                  <td className="py-3 text-ink">{ev.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
