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
        description="Analyze an alert in Incident intake to inspect the deterministic risk score, original vs assessed severity, confidence text, recommendations, and read-only approvals."
      />
    );
  }

  const risk = activeAnalysis.risk_assessment;
  const origSeverity = activeAnalysis.triage.original_severity;
  const triageSeverity = activeAnalysis.triage.assessed_severity;

  return (
    <div className="space-y-6">
      {!risk ? (
        <EmptyState
          icon={<ShieldAlert className="h-5 w-5" />}
          title="Risk assessment unavailable"
          description={`Risk assessment status is '${activeAnalysis.risk_assessment_status}'. No fabricated score is displayed.`}
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-12">
          <Card className="lg:col-span-4">
            <CardHeader>
              <CardTitle>Risk gauge</CardTitle>
              <Badge className="font-mono">v{risk.assessment_version}</Badge>
            </CardHeader>
            <CardContent className="flex flex-col items-center gap-4 text-center">
              <RiskScoreGauge score={risk.score} classification={risk.classification} />

              <div className="grid w-full grid-cols-3 gap-2 rounded-lg border border-line bg-canvas p-3 text-left text-xs">
                <div>
                  <div className="text-ink-muted">Original</div>
                  <div className="mt-1">
                    <SeverityBadge severity={origSeverity} />
                  </div>
                </div>
                <div>
                  <div className="text-ink-muted">Triage</div>
                  <div className="mt-1">
                    <SeverityBadge severity={triageSeverity} />
                  </div>
                </div>
                <div>
                  <div className="text-ink-muted">Risk</div>
                  <div className="mt-1">
                    <SeverityBadge severity={risk.classification} />
                  </div>
                </div>
              </div>

              <p className="text-xs leading-relaxed text-ink-muted">{risk.explanation}</p>
            </CardContent>
          </Card>

          <Card className="lg:col-span-5">
            <CardHeader>
              <CardTitle>Factor waterfall</CardTitle>
              <Badge>
                {risk.contributing_factors.length + risk.mitigating_factors.length} factor(s)
              </Badge>
            </CardHeader>
            <CardContent className="space-y-4">
              <RiskFactorChart risk={risk} />
              <div className="space-y-2 text-xs">
                {risk.contributing_factors.map((f) => (
                  <div
                    key={`c-${f.factor}-${f.reason}`}
                    className="flex items-start justify-between gap-2 rounded-lg border border-line-subtle bg-canvas px-3 py-2"
                  >
                    <div>
                      <div className="font-medium text-ink">{formatLabel(f.factor)}</div>
                      <div className="mt-0.5 text-ink-muted">{f.reason}</div>
                    </div>
                    <span className="shrink-0 font-mono font-semibold text-[#F8B07C]">
                      +{f.points}
                    </span>
                  </div>
                ))}
                {risk.mitigating_factors.map((f) => (
                  <div
                    key={`m-${f.factor}-${f.reason}`}
                    className="flex items-start justify-between gap-2 rounded-lg border border-line-subtle bg-canvas px-3 py-2"
                  >
                    <div>
                      <div className="font-medium text-ink">{formatLabel(f.factor)}</div>
                      <div className="mt-0.5 text-ink-muted">{f.reason}</div>
                    </div>
                    <span className="shrink-0 font-mono font-semibold text-[#73E5BA]">
                      {f.points}
                    </span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          {/* Honest confidence card: displays actual backend text without hardcoded weights or text parsing */}
          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle>Assessment confidence</CardTitle>
              <Badge className="border-[#8B7CF6]/40 bg-[#8B7CF6]/12 capitalize text-[#C4B8FF]">
                {risk.confidence_level}
              </Badge>
            </CardHeader>
            <CardContent className="space-y-4">
              <p className="text-xs text-ink-muted">
                Evidence quality, separate from risk severity.
              </p>
              <div className="flex items-baseline gap-2">
                <span className="text-4xl font-semibold text-ink">
                  {Math.round(risk.confidence * 100)}%
                </span>
                <span className="font-mono text-xs text-ink-dim">({risk.confidence})</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-raised">
                <div
                  className="h-full rounded-full bg-[#8B7CF6] transition-all duration-500"
                  style={{ width: `${Math.round(risk.confidence * 100)}%` }}
                />
              </div>
              <p className="text-xs leading-relaxed text-ink-muted">
                {risk.confidence_explanation}
              </p>
              {risk.evidence_references.length > 0 ? (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {risk.evidence_references.map((ref) => (
                    <Badge key={ref} className="font-mono text-accent">
                      {ref}
                    </Badge>
                  ))}
                </div>
              ) : null}
            </CardContent>
          </Card>
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Defensive response recommendations</CardTitle>
          <Badge>{activeAnalysis.response_recommendations.length}</Badge>
        </CardHeader>
        <CardContent className="space-y-3">
          {activeAnalysis.response_recommendations.length === 0 ? (
            <p className="text-xs text-ink-muted">No recommendations generated.</p>
          ) : (
            activeAnalysis.response_recommendations.map((rec) => (
              <div
                key={rec.recommendation_id}
                className="rounded-xl border border-line bg-canvas p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-xs font-medium text-accent">
                      {rec.recommendation_id}
                    </span>
                    <span className="text-sm font-semibold text-ink">{rec.title}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={rec.priority} />
                    <StatusPill status={rec.execution_status} label="Not executed" />
                    {rec.requires_human_approval ? (
                      <StatusPill status="pending" label="Approval required" />
                    ) : null}
                  </div>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-ink-muted">{rec.description}</p>
                <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs text-ink-dim">
                  <span>{formatLabel(rec.category)}</span>
                  <span>·</span>
                  <span>Impact: {rec.operational_impact}</span>
                  {rec.supporting_evidence_refs.map((ref) => (
                    <Badge key={ref} className="font-mono">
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
          <CardTitle>Human approval records (read-only)</CardTitle>
          <Badge>{activeAnalysis.approval_records.length}</Badge>
        </CardHeader>
        <CardContent className="space-y-3">
          {activeAnalysis.approval_records.length === 0 ? (
            <p className="text-xs text-ink-muted">
              No human approval records were required for this analysis.
            </p>
          ) : (
            <>
              <p className="text-xs text-ink-dim">
                Approval mutation and action execution endpoints are not implemented yet.
              </p>
              <div className="space-y-2.5">
                {activeAnalysis.approval_records.map((approval) => (
                  <div
                    key={approval.approval_id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#F5B14C]/30 bg-[#F5B14C]/8 px-4 py-3 text-xs"
                  >
                    <div>
                      <div className="font-medium text-ink">
                        <span className="mr-2 font-mono text-[#F8CE88]">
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
