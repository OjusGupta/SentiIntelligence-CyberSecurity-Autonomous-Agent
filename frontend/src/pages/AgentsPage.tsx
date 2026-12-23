import { useState } from "react";
import { Cpu } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { AgentWorkflowGraph } from "@/components/agents/AgentWorkflowGraph";
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  StatusPill,
} from "@/components/ui/primitives";
import { formatDuration, formatLabel, formatTimestamp } from "@/utils/format";

export function AgentsPage() {
  const { activeAnalysis } = useAnalysis();
  const [selectedAgent, setSelectedAgent] = useState<string | null>("supervisor");

  if (!activeAnalysis) {
    return (
      <EmptyState
        icon={<Cpu className="h-5 w-5" />}
        title="No workflow execution trace yet"
        description="Submit an alert in Incident Intake to visualize actual supervisor routing decisions, specialist node statuses, execution durations, and audit summaries."
      />
    );
  }

  const selectedRecords = activeAnalysis.execution_trace.filter(
    (rec) => rec.agent_name === selectedAgent
  );
  const selectedLatest = selectedRecords[selectedRecords.length - 1];

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader className="flex-wrap">
          <div className="flex items-center gap-2">
            <CardTitle>Holographic Multi-Agent Orchestration</CardTitle>
            <Badge className="border-accent/35 font-mono text-accent">
              {activeAnalysis.alert_id}
            </Badge>
          </div>
          <div className="flex items-center gap-2">
            <Badge>Recorded execution history</Badge>
            <StatusPill status={activeAnalysis.workflow_status} />
          </div>
        </CardHeader>
        <CardContent className="grid gap-4 xl:grid-cols-4">
          <div className="xl:col-span-3">
            <AgentWorkflowGraph
              analysis={activeAnalysis}
              selectedAgent={selectedAgent}
              onSelectAgent={setSelectedAgent}
            />
          </div>

          <div className="rounded-2xl border border-line bg-[#03050b]/75 p-4 text-xs backdrop-blur-md">
            <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
              Node Inspector
            </div>
            <h4 className="font-display mt-1 text-base font-semibold text-ink">
              {selectedAgent ? formatLabel(selectedAgent) : "Select a node"}
            </h4>

            {selectedAgent === "supervisor" ? (
              <div className="mt-3 space-y-2.5 text-ink-muted">
                <p>
                  Emitted{" "}
                  <span className="font-mono text-accent">
                    {activeAnalysis.supervisor_decisions.length}
                  </span>{" "}
                  routing decision(s).
                </p>
                <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                  {activeAnalysis.supervisor_decisions.map((decision) => (
                    <div
                      key={decision.step}
                      className="rounded-xl border border-line-subtle bg-surface/80 p-2.5"
                    >
                      <div className="flex items-center justify-between font-mono text-[10px]">
                        <span className="text-accent">STEP {decision.step}</span>
                        <span className="text-[#c5a3ff]">{decision.next_node}</span>
                      </div>
                      <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
                        {decision.reason}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            ) : selectedLatest ? (
              <div className="mt-3 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Status</span>
                  <StatusPill status={selectedLatest.status} />
                </div>
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Attempt</span>
                  <span className="font-mono text-ink">{selectedLatest.attempt}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Duration</span>
                  <span className="font-mono text-ice">
                    {formatDuration(selectedLatest.duration_ms)}
                  </span>
                </div>
                <div>
                  <span className="font-mono text-[10px] uppercase text-ink-dim">
                    Routing Reason
                  </span>
                  <p className="mt-1 leading-relaxed text-ink-muted">
                    {selectedLatest.routing_reason ?? "—"}
                  </p>
                </div>
                <div>
                  <span className="font-mono text-[10px] uppercase text-ink-dim">Summary</span>
                  <p className="mt-1 leading-relaxed text-ink">
                    {selectedLatest.summary ?? "—"}
                  </p>
                </div>
                {selectedLatest.error ? (
                  <div className="rounded-xl border border-[#ff4567]/35 bg-[#ff4567]/12 p-2.5 text-[#ffc2cd]">
                    {selectedLatest.error}
                  </div>
                ) : null}
                <div className="pt-1 font-mono text-[10px] text-ink-dim">
                  {formatTimestamp(selectedLatest.started_at)}
                </div>
              </div>
            ) : (
              <p className="mt-3 text-ink-muted">
                No execution record exists for this node in the current analysis.
              </p>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Complete Execution Trace</CardTitle>
          <Badge>{activeAnalysis.execution_trace.length} record(s)</Badge>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-line-subtle font-mono text-[10px] uppercase tracking-wider text-ink-dim">
                <th className="pb-2.5 pr-4 font-medium">Agent</th>
                <th className="pb-2.5 pr-4 font-medium">Status</th>
                <th className="pb-2.5 pr-4 font-medium">Attempt</th>
                <th className="pb-2.5 pr-4 font-medium">Duration</th>
                <th className="pb-2.5 font-medium">Summary / Routing Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle">
              {activeAnalysis.execution_trace.map((rec, idx) => (
                <tr
                  key={`${rec.agent_name}-${idx}`}
                  onClick={() => setSelectedAgent(rec.agent_name)}
                  className="cursor-pointer transition-colors hover:bg-accent/5"
                >
                  <td className="py-3 pr-4 font-mono font-medium text-accent">
                    {formatLabel(rec.agent_name)}
                  </td>
                  <td className="py-3 pr-4">
                    <StatusPill status={rec.status} />
                  </td>
                  <td className="py-3 pr-4 font-mono text-ink-muted">{rec.attempt}</td>
                  <td className="py-3 pr-4 font-mono text-ice/80">
                    {formatDuration(rec.duration_ms)}
                  </td>
                  <td className="py-3 text-ink">
                    {rec.summary ?? rec.error ?? rec.routing_reason ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
