import { Activity, ShieldAlert } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { RiskFactorChart, RiskScoreGauge } from "@/components/risk/RiskVisuals";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  SeverityBadge,
  StatusPill,
} from "@/components/ui/primitives";
import { formatLabel } from "@/utils/format";

export function RiskPage() {
  const { activeAnalysis } = useAnalysis();

  if (!activeAnalysis) {
    return (
      <EmptyState
        icon={<Activity className="h-5 w-5" />}
        title="No risk assessment available"
        description="Analyze an alert in Incident Intake to inspect the illuminated risk score, original severity vs calculated risk, separate confidence breakdown, recommendations, and pending approval records."
      />
    );
  }

  const risk = activeAnalysis.risk_assessment;
  const origSeverity = activeAnalysis.triage.original_severity;

  return (
    <div className="space-y-5">
      {!risk ? (
        <EmptyState
          icon={<ShieldAlert className="h-5 w-5" />}
          title="Risk assessment unavailable"
          description={`Risk assessment status is '${activeAnalysis.risk_assessment_status}'. No fabricated score is displayed.`}
        />
      ) : (
        <>
          <div className="grid gap-5 lg:grid-cols-12">
            {/* Large illuminated Risk Gauge + independent Original vs Calculated Severity */}
            <Card className="lg:col-span-5">
              <CardHeader>
                <CardTitle>Risk Intelligence Gauge</CardTitle>
                <Badge className="font-mono text-ice">v{risk.assessment_version}</Badge>
              </CardHeader>
              <CardContent className="flex flex-col items-center gap-4 text-center">
                <RiskScoreGauge score={risk.score} classification={risk.classification} />

                <div className="grid w-full grid-cols-2 gap-3 rounded-xl border border-line bg-[#03050b]/65 p-3 text-xs">
                  <div className="text-left">
                    <div className="font-mono text-[9px] uppercase tracking-wider text-ink-dim">
                      Original Alert Severity
                    </div>
                    <div className="mt-1.5">
                      <SeverityBadge severity={origSeverity} />
                    </div>
                  </div>
                  <div className="text-left">
                    <div className="font-mono text-[9px] uppercase tracking-wider text-ink-dim">
                      Calculated Risk
                    </div>
                    <div className="mt-1.5">
                      <SeverityBadge severity={risk.classification} />
                    </div>
                  </div>
                </div>

                <p className="text-xs leading-relaxed text-ink-muted">{risk.explanation}</p>
              </CardContent>
            </Card>

            {/* Compact scoring factor list + chart */}
            <Card className="lg:col-span-4">
              <CardHeader>
                <CardTitle>Scoring Factors</CardTitle>
                <Badge>
                  {risk.contributing_factors.length + risk.mitigating_factors.length} factor(s)
                </Badge>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2 text-xs">
                  {risk.contributing_factors.map((f) => (
                    <div
                      key={`c-${f.factor}-${f.reason}`}
                      className="flex items-start justify-between gap-2 rounded-xl border border-[#ff8c3a]/25 bg-[#ff8c3a]/6 px-3 py-2"
                    >
                      <div>
                        <div className="font-medium text-ink">{formatLabel(f.factor)}</div>
                        <div className="mt-0.5 text-[11px] text-ink-muted">{f.reason}</div>
                      </div>
                      <span className="shrink-0 font-mono text-xs font-bold text-[#ffb47a]">
                        +{f.points}
                      </span>
                    </div>
                  ))}
                  {risk.mitigating_factors.map((f) => (
                    <div
                      key={`m-${f.factor}-${f.reason}`}
                      className="flex items-start justify-between gap-2 rounded-xl border border-[#20e3a2]/30 bg-[#20e3a2]/8 px-3 py-2"
                    >
                      <div>
                        <div className="font-medium text-ink">{formatLabel(f.factor)}</div>
                        <div className="mt-0.5 text-[11px] text-ink-muted">{f.reason}</div>
                      </div>
                      <span className="shrink-0 font-mono text-xs font-bold text-[#20e3a2]">
                        {f.points}
                      </span>
                    </div>
                  ))}
                </div>
                <RiskFactorChart risk={risk} />
              </CardContent>
            </Card>

            {/* Distinct Confidence Card (NOT risk severity) */}
            <Card className="lg:col-span-3">
              <CardHeader>
                <CardTitle>Assessment Confidence</CardTitle>
                <Badge className="border-[#9b5cff]/45 bg-[#9b5cff]/14 capitalize text-[#c5a3ff]">
                  {risk.confidence_level}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="font-mono text-[10px] uppercase tracking-wider text-ink-dim">
                  Evidence quality — separate from risk
                </p>
                <div className="flex items-baseline gap-2">
                  <span className="font-display text-5xl font-bold text-[#c5a3ff] drop-shadow-[0_0_18px_rgba(155,92,255,0.4)]">
                    {Math.round(risk.confidence * 100)}%
                  </span>
                  <span className="font-mono text-xs text-ink-dim">({risk.confidence})</span>
                </div>
                <div className="h-2.5 overflow-hidden rounded-full bg-navy">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-[#2684ff] via-[#7c3aed] to-[#9b5cff] transition-all duration-500"
                    style={{ width: `${Math.round(risk.confidence * 100)}%` }}
                  />
                </div>
                <p className="text-xs leading-relaxed text-ink-muted">
                  {risk.confidence_explanation}
                </p>
                {risk.evidence_references.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {risk.evidence_references.map((ref) => (
                      <Badge key={ref} className="border-accent/25 font-mono text-[10px] text-accent">
                        {ref}
                      </Badge>
                    ))}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          </div>
        </>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Defensive Response Recommendations</CardTitle>
          <Badge>{activeAnalysis.response_recommendations.length} recommendation(s)</Badge>
        </CardHeader>
        <CardContent className="space-y-3">
          {activeAnalysis.response_recommendations.length === 0 ? (
            <p className="text-xs text-ink-muted">
              No recommendations were generated for this analysis.
            </p>
          ) : (
            activeAnalysis.response_recommendations.map((rec) => (
              <div
                key={rec.recommendation_id}
                className="rounded-2xl border border-line bg-[#03050b]/65 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-xs font-semibold text-accent">
                      {rec.recommendation_id}
                    </span>
                    <span className="font-display text-sm font-semibold text-ink">{rec.title}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={rec.priority} />
                    <StatusPill status={rec.execution_status} label="Not Executed" />
                    {rec.requires_human_approval ? (
                      <StatusPill status="pending" label="Approval Required" />
                    ) : null}
                  </div>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-ink-muted">{rec.description}</p>
                <div className="mt-2.5 flex flex-wrap items-center gap-2 font-mono text-[10px] text-ink-dim">
                  <span>{formatLabel(rec.category)}</span>
                  <span>•</span>
                  <span>Impact: {rec.operational_impact}</span>
                  {rec.supporting_evidence_refs.map((ref) => (
                    <Badge key={ref} className="font-mono text-[10px]">
                      {ref}
                    </Badge>
                  ))}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Human Approval Records (Read-Only)</CardTitle>
          <Badge>{activeAnalysis.approval_records.length} record(s)</Badge>
        </CardHeader>
        <CardContent className="space-y-3">
          {activeAnalysis.approval_records.length === 0 ? (
            <p className="text-xs text-ink-muted">
              No human approval records were required for this analysis.
            </p>
          ) : (
            <>
              <p className="text-xs text-ink-dim">
                Approval mutation and action execution endpoints are not implemented yet. Records below reflect read-only backend state.
              </p>
              <div className="space-y-2.5">
                {activeAnalysis.approval_records.map((approval) => (
                  <div
                    key={approval.approval_id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#ffb547]/30 bg-[#ffb547]/8 px-4 py-3 text-xs"
                  >
                    <div>
                      <div className="font-semibold text-ink">
                        <span className="mr-2 font-mono text-[#ffd084]">
                          {approval.approval_id}
                        </span>
                        {approval.action_title}
                      </div>
                      <p className="mt-0.5 text-ink-muted">{approval.reason}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge>Role: {approval.required_role}</Badge>
                      <StatusPill status={approval.status} />
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
