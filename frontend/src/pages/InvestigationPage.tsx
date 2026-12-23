import { useState } from "react";
import { AlertCircle, ArrowRight, Search } from "lucide-react";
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
  supporting: "border-[#F58A42]/40 bg-[#F58A42]/14 text-[#F8B07C]",
  conflicting: "border-[#2BD999]/40 bg-[#2BD999]/12 text-[#73E5BA]",
  neutral: "border-[#8796AD]/30 bg-[#8796AD]/10 text-[#A8B5C9]",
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
        description="Analyze an alert in Incident intake to inspect findings, facts, hypotheses, missing telemetry, and the traceable evidence chain."
      />
    );
  }

  const filteredEvidence = activeAnalysis.correlated_evidence.filter((ev) => {
    if (stanceFilter !== "all" && ev.stance !== stanceFilter) return false;
    if (categoryFilter !== "all" && ev.evidence_category !== categoryFilter) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Investigation summary</CardTitle>
          <Badge className="font-mono text-accent">{activeAnalysis.alert_id}</Badge>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-ink">{activeAnalysis.investigation.summary}</p>
          {activeAnalysis.investigation.missing_information.length > 0 ? (
            <div className="rounded-xl border border-[#F5B14C]/35 bg-[#F5B14C]/10 p-3.5 text-xs text-[#FBE0AF]">
              <div className="flex items-center gap-2 font-semibold">
                <AlertCircle className="h-4 w-4 text-[#F5B14C]" />
                <span>Missing telemetry</span>
              </div>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-[#FBE0AF]/90">
                {activeAnalysis.investigation.missing_information.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Traceable Evidence Chain */}
      <Card>
        <CardHeader>
          <CardTitle>Traceable evidence chain</CardTitle>
          <Badge>{activeAnalysis.correlated_evidence.length} item(s)</Badge>
        </CardHeader>
        <CardContent>
          {activeAnalysis.correlated_evidence.length === 0 ? (
            <p className="text-xs text-ink-muted">No correlated evidence recorded.</p>
          ) : (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {activeAnalysis.correlated_evidence.map((ev, idx) => (
                <div key={ev.evidence_id} className="flex items-center gap-2">
                  <div className="rounded-lg border border-line bg-canvas px-3 py-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-accent">{ev.evidence_id}</span>
                      <span className="text-ink-dim">·</span>
                      <span className="font-mono text-ink-muted">{ev.source_agent}</span>
                    </div>
                    <div className="mt-0.5 capitalize text-ink-dim">{ev.evidence_category}</div>
                  </div>
                  {idx < activeAnalysis.correlated_evidence.length - 1 ? (
                    <ArrowRight className="h-3.5 w-3.5 text-ink-dim" />
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Findings — observed facts vs hypotheses</CardTitle>
          <Badge>{activeAnalysis.findings.length}</Badge>
        </CardHeader>
        <CardContent className="space-y-4">
          {activeAnalysis.findings.map((finding) => {
            const { fact, hypothesis } = splitFactAndHypothesis(finding.reasoning);
            return (
              <div
                key={`${finding.finding_type}-${finding.description}`}
                className="rounded-xl border border-line bg-canvas p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-accent">
                    {finding.finding_type}
                  </span>
                  <Badge>Evidence support: {Math.round(finding.confidence * 100)}%</Badge>
                </div>
                <p className="mt-2 text-sm font-medium text-ink">{finding.description}</p>

                <div className="mt-3.5 grid gap-3 md:grid-cols-2">
                  <div className="rounded-lg border border-[#4FD8F5]/30 bg-[#4FD8F5]/8 p-3.5">
                    <div className="text-xs font-semibold text-[#4FD8F5]">Observed fact</div>
                    <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">{fact}</p>
                  </div>
                  <div className="rounded-lg border border-[#8B7CF6]/35 bg-[#8B7CF6]/10 p-3.5">
                    <div className="text-xs font-semibold text-[#C4B8FF]">
                      Hypothesis (unconfirmed)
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
          <div className="flex items-center gap-2.5">
            <CardTitle>Correlated evidence table</CardTitle>
            <Badge>
              {filteredEvidence.length} / {activeAnalysis.correlated_evidence.length}
            </Badge>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={stanceFilter}
              onChange={(e) => setStanceFilter(e.target.value as "all" | EvidenceStance)}
              className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
            >
              <option value="all">All stances</option>
              <option value="supporting">Supporting</option>
              <option value="conflicting">Conflicting</option>
              <option value="neutral">Neutral</option>
            </select>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as "all" | EvidenceCategory)}
              className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink focus:border-accent focus:outline-none"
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
              <tr className="border-b border-line-subtle text-ink-muted">
                <th className="pb-2.5 pr-4 font-medium">ID</th>
                <th className="pb-2.5 pr-4 font-medium">Category</th>
                <th className="pb-2.5 pr-4 font-medium">Stance</th>
                <th className="pb-2.5 pr-4 font-medium">Source agent</th>
                <th className="pb-2.5 pr-4 font-medium">Reference</th>
                <th className="pb-2.5 font-medium">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle">
              {filteredEvidence.map((ev) => (
                <tr key={ev.evidence_id} className="hover:bg-raised/45">
                  <td className="py-3 pr-4 font-mono text-accent">{ev.evidence_id}</td>
                  <td className="py-3 pr-4 capitalize text-ink">{ev.evidence_category}</td>
                  <td className="py-3 pr-4">
                    <span
                      className={cn(
                        "inline-flex rounded-full border px-2 py-0.5 text-xs font-medium capitalize",
                        STANCE_STYLES[ev.stance]
                      )}
                    >
                      {ev.stance}
                    </span>
                  </td>
                  <td className="py-3 pr-4 font-mono text-ink-muted">{ev.source_agent}</td>
                  <td className="py-3 pr-4 font-mono text-ink-dim">{ev.source_reference}</td>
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
