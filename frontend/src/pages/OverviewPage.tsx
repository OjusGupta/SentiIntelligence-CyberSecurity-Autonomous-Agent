import { Link } from "react-router-dom";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { ArrowRight } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { ThreatGlobe3D } from "@/components/dashboard/ThreatGlobe3D";
import { SentinelShieldMark } from "@/components/layout/Sidebar";
import {
  Badge,
  Button,
  EmptyState,
  SeverityBadge,
  StatusPill,
} from "@/components/ui/primitives";
import { formatTimestamp } from "@/utils/format";

const RISK_COLORS: Record<string, string> = {
  critical: "#FF5470",
  high: "#F58A42",
  medium: "#F5B14C",
  low: "#2BD999",
};

export function OverviewPage() {
  const {
    runs,
    latestRunByAlert,
    activeRun,
    activeAnalysis,
    health,
    healthStatus,
    setActiveRun,
  } = useAnalysis();

  // Risk distribution counts each unique alert ONCE using its latest run.
  const alertSeverityCounts = latestRunByAlert.reduce(
    (acc, run) => {
      const sev =
        run.analysis.risk_assessment?.classification ??
        run.analysis.triage.assessed_severity;
      acc[sev] = (acc[sev] ?? 0) + 1;
      return acc;
    },
    {} as Record<string, number>
  );

  const donutData = (["critical", "high", "medium", "low"] as const)
    .map((level) => ({
      name: level.charAt(0).toUpperCase() + level.slice(1),
      key: level,
      value: alertSeverityCounts[level] ?? 0,
    }))
    .filter((entry) => entry.value > 0);

  const uniqueAlertCount = latestRunByAlert.length;
  const totalRunCount = runs.length;
  const pendingApprovals = latestRunByAlert.reduce(
    (sum, r) => sum + r.analysis.approval_records.length,
    0
  );
  const tiStatus = activeAnalysis?.threat_intelligence;
  const activeRisk = activeAnalysis?.risk_assessment ?? null;

  return (
    <div className="space-y-6">
      {/* HERO: Single focal 3D dotted-land globe + calm side readout (no overlapping lines) */}
      <section className="sx-panel sx-stage-light relative overflow-hidden rounded-2xl px-6 py-6 sm:px-10 sm:py-8">
        <div className="grid items-center gap-8 lg:grid-cols-12">
          {/* Left: Risk & incident identity readout */}
          <div className="space-y-5 lg:col-span-6 xl:col-span-7">
            <div className="flex items-center gap-3">
              <SentinelShieldMark size={32} />
              <div>
                <p className="text-xs font-medium text-ink-muted">
                  SentinelX Command Center
                </p>
                <p className="text-xs text-ink-dim">
                  Deterministic multi-agent triage and risk assessment
                </p>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-baseline gap-x-4 gap-y-2">
                <span className="text-5xl font-semibold tracking-tight text-ink sm:text-6xl">
                  {activeRisk ? activeRisk.score : "—"}
                </span>
                <span className="text-lg font-medium text-ink-muted">
                  {activeRisk ? "/ 100 risk score" : "No active alert"}
                </span>
                {activeRisk ? (
                  <SeverityBadge severity={activeRisk.classification} />
                ) : null}
              </div>

              {activeRun && activeAnalysis ? (
                <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
                  <span className="font-mono text-accent">
                    {activeAnalysis.alert_id}
                  </span>
                  <span className="text-ink-dim">·</span>
                  <span className="font-mono text-ink-muted">
                    Run {activeRun.alertRunNumber}
                  </span>
                  <span className="text-ink-dim">·</span>
                  <span>
                    Original severity:{" "}
                    <span className="font-medium capitalize text-ink">
                      {activeAnalysis.triage.original_severity}
                    </span>
                  </span>
                  {activeRisk ? (
                    <>
                      <span className="text-ink-dim">·</span>
                      <span>
                        Confidence:{" "}
                        <span className="font-medium capitalize text-ink">
                          {activeRisk.confidence_level} ({activeRisk.confidence})
                        </span>
                      </span>
                    </>
                  ) : null}
                </div>
              ) : (
                <p className="max-w-lg text-sm leading-relaxed text-ink-muted">
                  Submit an alert from Incident Intake to execute the supervisor workflow and inspect correlated evidence, IOC status, and risk scoring.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link to="/alerts">
                <Button size="md">
                  Analyze alert
                  <ArrowRight className="h-4 w-4" />
                </Button>
              </Link>
              {activeAnalysis ? (
                <Link to="/agents">
                  <Button size="md" variant="secondary">
                    Inspect agent run
                  </Button>
                </Link>
              ) : null}
              {activeAnalysis ? (
                <Link to="/risk">
                  <Button size="md" variant="ghost">
                    View risk breakdown
                  </Button>
                </Link>
              ) : null}
            </div>
          </div>

          {/* Right: Realistic 3D dotted-land Earth globe */}
          <div className="flex items-center justify-center lg:col-span-6 xl:col-span-5">
            <ThreatGlobe3D classification={activeRisk?.classification ?? null} />
          </div>
        </div>
      </section>

      {/* COMPACT STATUS RAIL (replaces 4 tall empty cards) */}
      <section
        aria-label="Session status summary"
        className="sx-panel grid grid-cols-2 divide-x divide-y divide-line-subtle rounded-xl lg:grid-cols-4 lg:divide-y-0"
      >
        <div className="px-5 py-3.5">
          <div className="text-xs text-ink-muted">Backend</div>
          <div className="mt-1 flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                healthStatus === "online"
                  ? "bg-[#2BD999] shadow-[0_0_8px_#2BD999]"
                  : healthStatus === "checking"
                    ? "bg-accent"
                    : "bg-[#FF5470]"
              }`}
            />
            <span className="text-sm font-semibold text-ink">
              {healthStatus === "online"
                ? `Online v${health?.version ?? "—"}`
                : healthStatus === "checking"
                  ? "Checking"
                  : "Offline"}
            </span>
          </div>
        </div>

        <div className="px-5 py-3.5">
          <div className="text-xs text-ink-muted">Session alerts / runs</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-sm font-semibold text-ink">
              {uniqueAlertCount} {uniqueAlertCount === 1 ? "alert" : "alerts"}
            </span>
            <span className="font-mono text-xs text-ink-dim">
              {totalRunCount} {totalRunCount === 1 ? "run" : "runs"}
            </span>
          </div>
        </div>

        <div className="px-5 py-3.5">
          <div className="text-xs text-ink-muted">Threat intelligence</div>
          <div className="mt-1 text-sm font-semibold text-ink">
            {tiStatus
              ? `${tiStatus.provider} · ${tiStatus.enabled ? "enabled" : "disabled"}`
              : "Disabled by default"}
          </div>
        </div>

        <div className="px-5 py-3.5">
          <div className="text-xs text-ink-muted">Pending approvals</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-sm font-semibold text-ink">{pendingApprovals}</span>
            <span className="text-xs text-ink-dim">No auto-execution</span>
          </div>
        </div>
      </section>

      {/* LOWER GRID: Recent analyses (wide), Risk donut (total alerts in center), Agent status */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Wide recent analyses table */}
        <section className="sx-panel rounded-xl lg:col-span-6 xl:col-span-7">
          <div className="flex items-center justify-between border-b border-line-subtle px-5 py-3.5">
            <div className="flex items-center gap-2.5">
              <h2 className="text-sm font-semibold text-ink">Recent analyses</h2>
              <Badge>
                {totalRunCount} {totalRunCount === 1 ? "run" : "runs"}
              </Badge>
            </div>
            <span className="text-xs text-ink-dim">Session only</span>
          </div>
          <div className="p-5">
            {runs.length === 0 ? (
              <EmptyState
                title="No analyses in this session"
                description="Historical records will appear here when database persistence is implemented. Submit an alert to inspect live results."
                action={
                  <Link to="/alerts">
                    <Button size="sm" variant="secondary">
                      Open incident intake
                    </Button>
                  </Link>
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-line-subtle text-ink-muted">
                      <th className="pb-2.5 pr-4 font-medium">Run</th>
                      <th className="pb-2.5 pr-4 font-medium">Alert ID</th>
                      <th className="pb-2.5 pr-4 font-medium">Category</th>
                      <th className="pb-2.5 pr-4 font-medium">Risk</th>
                      <th className="pb-2.5 pr-4 font-medium">Status</th>
                      <th className="pb-2.5 font-medium">Recorded</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {runs.map((run) => {
                      const isActive = activeRun?.runNumber === run.runNumber;
                      return (
                        <tr
                          key={`run-${run.runNumber}`}
                          onClick={() => setActiveRun(run)}
                          className={`cursor-pointer transition-colors ${
                            isActive ? "bg-raised/85" : "hover:bg-raised/45"
                          }`}
                        >
                          <td className="py-3 pr-4 font-mono text-ink-muted">
                            <div className="flex items-center gap-1.5">
                              <span>Run {run.runNumber}</span>
                              {run.isRerun ? (
                                <Badge className="border-[#8B7CF6]/35 bg-[#8B7CF6]/12 text-[#C4B8FF]">
                                  Re-run {run.alertRunNumber}
                                </Badge>
                              ) : null}
                            </div>
                          </td>
                          <td className="py-3 pr-4 font-mono text-accent">
                            {run.analysis.alert_id}
                          </td>
                          <td className="py-3 pr-4 capitalize text-ink">
                            {run.analysis.triage.category.replace(/_/g, " ")}
                          </td>
                          <td className="py-3 pr-4">
                            <SeverityBadge
                              severity={
                                run.analysis.risk_assessment?.classification ??
                                run.analysis.triage.assessed_severity
                              }
                            />
                          </td>
                          <td className="py-3 pr-4">
                            <StatusPill status={run.analysis.workflow_status} />
                          </td>
                          <td className="py-3 font-mono text-ink-dim">
                            {formatTimestamp(run.recordedAt)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {/* Risk distribution donut (unique alerts, latest run each, total centered) */}
        <section className="sx-panel rounded-xl lg:col-span-3">
          <div className="flex items-center justify-between border-b border-line-subtle px-5 py-3.5">
            <h2 className="text-sm font-semibold text-ink">Risk distribution</h2>
            <span className="text-xs text-ink-dim">Latest per alert</span>
          </div>
          <div className="flex flex-col items-center justify-center p-5">
            {donutData.length === 0 ? (
              <div className="flex h-48 items-center justify-center text-center text-xs text-ink-muted">
                No unique alerts analyzed yet.
              </div>
            ) : (
              <>
                <div className="relative h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={donutData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={56}
                        outerRadius={76}
                        paddingAngle={2}
                        stroke="#0B111C"
                        strokeWidth={2}
                      >
                        {donutData.map((entry) => (
                          <Cell key={entry.key} fill={RISK_COLORS[entry.key]} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#111A29",
                          border: "1px solid rgba(230,237,247,0.14)",
                          borderRadius: "8px",
                          color: "#E6EDF7",
                          fontSize: "12px",
                        }}
                        formatter={(value) => [
                          `${value} ${Number(value) === 1 ? "alert" : "alerts"}`,
                          "Latest run",
                        ]}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                    <span className="text-2xl font-semibold text-ink">
                      {uniqueAlertCount}
                    </span>
                    <span className="text-xs text-ink-muted">
                      {uniqueAlertCount === 1 ? "alert" : "alerts"}
                    </span>
                  </div>
                </div>
                <div className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1.5 text-xs text-ink-muted">
                  {donutData.map((item) => (
                    <span key={item.key} className="inline-flex items-center gap-1.5">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: RISK_COLORS[item.key] }}
                      />
                      {item.name}: {item.value}
                    </span>
                  ))}
                </div>
              </>
            )}
          </div>
        </section>

        {/* Compact agent status (active run) */}
        <section className="sx-panel rounded-xl lg:col-span-3 xl:col-span-2">
          <div className="flex items-center justify-between border-b border-line-subtle px-5 py-3.5">
            <h2 className="text-sm font-semibold text-ink">Agent status</h2>
          </div>
          <div className="space-y-3 p-5 text-xs">
            {!activeAnalysis ? (
              <p className="text-ink-muted">
                No execution trace recorded in this session yet.
              </p>
            ) : (
              <>
                <div className="flex items-center justify-between border-b border-line-subtle pb-2.5">
                  <span className="text-ink-muted">Completed</span>
                  <span className="font-mono font-medium text-[#2BD999]">
                    {activeAnalysis.completed_agents.length}
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-line-subtle pb-2.5">
                  <span className="text-ink-muted">Skipped</span>
                  <span className="font-mono font-medium text-ink-muted">
                    {activeAnalysis.skipped_agents.length}
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-line-subtle pb-2.5">
                  <span className="text-ink-muted">Failed</span>
                  <span className="font-mono font-medium text-[#FF5470]">
                    {activeAnalysis.failed_agents.length}
                  </span>
                </div>
                <div className="pt-1">
                  <Link
                    to="/agents"
                    className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"
                  >
                    Open trace
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </div>
              </>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
