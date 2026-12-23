import { useEffect, useState } from "react";
import { Cpu, Play, Square } from "lucide-react";
import { useAnalysis } from "@/app/AnalysisContext";
import { AgentWorkflowGraph } from "@/components/agents/AgentWorkflowGraph";
import {
  Badge,
  Button,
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
  const [replayIndex, setReplayIndex] = useState<number | null>(null);

  useEffect(() => {
    if (replayIndex === null || !activeAnalysis) return;
    if (replayIndex >= activeAnalysis.execution_trace.length) {
      setReplayIndex(null);
      return;
    }
    const timer = window.setTimeout(() => {
      setReplayIndex((idx) => (idx === null ? null : idx + 1));
    }, 650);
    return () => window.clearTimeout(timer);
  }, [replayIndex, activeAnalysis]);

  if (!activeAnalysis) {
    return (
      <EmptyState
        icon={<Cpu className="h-5 w-5" />}
        title="No workflow execution trace yet"
        description="Submit an alert in Incident intake to visualize actual supervisor routing decisions, specialist statuses, and durations."
      />
    );
  }

  const replayActiveAgent =
    replayIndex !== null
      ? activeAnalysis.execution_trace[replayIndex]?.agent_name ?? null
      : null;

  const selectedRecords = activeAnalysis.execution_trace.filter(
    (rec) => rec.agent_name === selectedAgent
  );
  const selectedLatest = selectedRecords[selectedRecords.length - 1];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex-wrap">
          <div className="flex items-center gap-2.5">
            <CardTitle>Supervisor orchestration graph</CardTitle>
            <Badge className="font-mono text-accent">{activeAnalysis.alert_id}</Badge>
          </div>
          <div className="flex items-center gap-2">
            {replayIndex === null ? (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setReplayIndex(0)}
              >
                <Play className="h-3.5 w-3.5" />
                Replay recorded trace
              </Button>
            ) : (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setReplayIndex(null)}
              >
                <Square className="h-3.5 w-3.5" />
                Stop replay
              </Button>
            )}
            <StatusPill status={activeAnalysis.workflow_status} />
          </div>
        </CardHeader>
        <CardContent className="grid gap-5 xl:grid-cols-4">
          <div className="xl:col-span-3">
            <AgentWorkflowGraph
              analysis={activeAnalysis}
              selectedAgent={selectedAgent}
              replayActiveAgent={replayActiveAgent}
              onSelectAgent={setSelectedAgent}
            />
          </div>

          <div className="rounded-xl border border-line bg-canvas p-4 text-xs">
            <div className="text-xs font-medium text-accent">Node inspector</div>
            <h4 className="mt-1 text-base font-semibold text-ink">
              {selectedAgent ? formatLabel(selectedAgent) : "Select a node"}
            </h4>

            {selectedAgent === "supervisor" ? (
              <div className="mt-3 space-y-2.5 text-ink-muted">
                <p>
                  Recorded{" "}
                  <span className="font-mono text-ink">
                    {activeAnalysis.supervisor_decisions.length}
                  </span>{" "}
                  routing decision(s).
                </p>
                <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                  {activeAnalysis.supervisor_decisions.map((decision) => (
                    <div
                      key={decision.step}
                      className="rounded-lg border border-line-subtle bg-raised p-2.5"
                    >
                      <div className="flex items-center justify-between font-mono text-xs">
                        <span className="text-accent">Step {decision.step}</span>
                        <span className="text-[#C4B8FF]">{decision.next_node}</span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-ink-muted">
                        {decision.reason}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            ) : selectedLatest ? (
              <div className="mt-3 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-ink-muted">Status</span>
                  <StatusPill status={selectedLatest.status} />
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-ink-muted">Attempt</span>
                  <span className="font-mono text-ink">{selectedLatest.attempt}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-ink-muted">Duration</span>
                  <span className="font-mono text-ink">
                    {formatDuration(selectedLatest.duration_ms)}
                  </span>
                </div>
                <div>
                  <span className="text-ink-muted">Routing reason</span>
                  <p className="mt-1 leading-relaxed text-ink">
                    {selectedLatest.routing_reason ?? "—"}
                  </p>
                </div>
                <div>
                  <span className="text-ink-muted">Summary</span>
                  <p className="mt-1 leading-relaxed text-ink">
                    {selectedLatest.summary ?? "—"}
                  </p>
                </div>
                {selectedLatest.error ? (
                  <div className="rounded-lg border border-[#FF5470]/35 bg-[#FF5470]/12 p-2.5 text-[#FFC4CF]">
                    {selectedLatest.error}
                  </div>
                ) : null}
                <div className="pt-1 font-mono text-xs text-ink-dim">
                  {formatTimestamp(selectedLatest.started_at)}
                </div>
              </div>
            ) : (
              <p className="mt-3 text-ink-muted">
                No execution record exists for this node in the active run.
              </p>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Complete execution trace</CardTitle>
          <Badge>{activeAnalysis.execution_trace.length} record(s)</Badge>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-line-subtle text-ink-muted">
                <th className="pb-2.5 pr-4 font-medium">Agent</th>
                <th className="pb-2.5 pr-4 font-medium">Status</th>
                <th className="pb-2.5 pr-4 font-medium">Attempt</th>
                <th className="pb-2.5 pr-4 font-medium">Duration</th>
                <th className="pb-2.5 font-medium">Summary / routing reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle">
              {activeAnalysis.execution_trace.map((rec, idx) => (
                <tr
                  key={`${rec.agent_name}-${idx}`}
                  onClick={() => setSelectedAgent(rec.agent_name)}
                  className={`cursor-pointer transition-colors ${
                    replayActiveAgent === rec.agent_name
                      ? "bg-[#4FD8F5]/10"
                      : "hover:bg-raised/50"
                  }`}
                >
                  <td className="py-3 pr-4 font-mono font-medium text-accent">
                    {formatLabel(rec.agent_name)}
                  </td>
                  <td className="py-3 pr-4">
                    <StatusPill status={rec.status} />
                  </td>
                  <td className="py-3 pr-4 font-mono text-ink-muted">{rec.attempt}</td>
                  <td className="py-3 pr-4 font-mono text-ink-muted">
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
