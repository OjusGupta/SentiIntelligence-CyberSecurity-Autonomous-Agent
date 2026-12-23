import { useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Cpu } from "lucide-react";
import { cn } from "@/utils/cn";
import { formatDuration } from "@/utils/format";
import type { AgentExecutionRecord, AgentExecutionStatus, AnalysisResponse } from "@/types/sentinelx";

export interface WorkflowNodeData extends Record<string, unknown> {
  label: string;
  agentKey: string;
  status: AgentExecutionStatus;
  durationMs: number | null;
  attempt: number;
  isSupervisor?: boolean;
  isTerminal?: boolean;
  selected?: boolean;
  replaying?: boolean;
}

const HIDDEN_HANDLE = "!h-0 !w-0 !min-h-0 !min-w-0 !border-0 !bg-transparent !opacity-0";

const STATUS_STYLE: Record<AgentExecutionStatus, string> = {
  completed: "border-[#4FD8F5]/45 bg-[#0B111C]",
  failed: "border-[#FF5470]/65 bg-[#1B0F17] shadow-[0_0_18px_rgba(255,84,112,0.18)]",
  skipped: "border-[#8796AD]/35 border-dashed bg-[#0B111C]/70 opacity-75",
  running: "border-[#4FD8F5]/70 bg-[#111A29]",
  pending: "border-line bg-[#0B111C]",
};

const STATUS_DOT: Record<AgentExecutionStatus, string> = {
  completed: "bg-[#4FD8F5]",
  failed: "bg-[#FF5470] shadow-[0_0_6px_#FF5470]",
  skipped: "bg-[#8796AD]",
  running: "bg-[#4FD8F5] shadow-[0_0_6px_#4FD8F5]",
  pending: "bg-[#F5B14C]",
};

function SentinelNode({ data }: NodeProps<Node<WorkflowNodeData>>) {
  if (data.isTerminal) {
    return (
      <div className="relative flex h-9 items-center justify-center rounded-full border border-line bg-raised px-5 font-mono text-xs font-medium text-ink">
        <Handle type="target" position={Position.Left} className={HIDDEN_HANDLE} />
        <span>{data.label}</span>
        <Handle type="source" position={Position.Right} className={HIDDEN_HANDLE} />
      </div>
    );
  }

  // Central hexagonal Supervisor node
  if (data.isSupervisor) {
    return (
      <div
        className={cn(
          "relative flex h-[126px] w-[146px] flex-col items-center justify-center text-center transition-transform",
          data.selected && "scale-[1.03]"
        )}
        style={{
          clipPath: "polygon(25% 4%, 75% 4%, 98% 50%, 75% 96%, 25% 96%, 2% 50%)",
          background: data.selected
            ? "linear-gradient(145deg, #8B7CF6, #4FD8F5)"
            : "linear-gradient(145deg, rgba(79,216,245,0.75), rgba(139,124,246,0.7))",
          padding: "1.5px",
          filter: data.selected
            ? "drop-shadow(0 0 20px rgba(139,124,246,0.45))"
            : "drop-shadow(0 0 14px rgba(79,216,245,0.22))",
        }}
      >
        <div
          className="flex h-full w-full flex-col items-center justify-center bg-[#0B111C] px-3"
          style={{ clipPath: "polygon(25% 4%, 75% 4%, 98% 50%, 75% 96%, 25% 96%, 2% 50%)" }}
        >
          <Handle type="target" position={Position.Left} id="left" className={HIDDEN_HANDLE} />
          <Handle type="source" position={Position.Top} id="src-top" className={HIDDEN_HANDLE} />
          <Handle type="source" position={Position.Bottom} id="src-bottom" className={HIDDEN_HANDLE} />
          <Handle type="source" position={Position.Right} id="right" className={HIDDEN_HANDLE} />
          <Cpu className="h-5 w-5 text-accent" />
          <span className="mt-1 text-xs font-semibold text-ink">Supervisor</span>
          <span className="text-xs text-ink-muted">Coordinator</span>
        </div>
      </div>
    );
  }

  return (
    <div
      className={cn(
        "relative min-w-[168px] rounded-xl border px-3.5 py-2.5 text-left transition-all",
        data.selected
          ? "border-[#8B7CF6] bg-[#16132b] shadow-[0_0_20px_rgba(139,124,246,0.35)]"
          : STATUS_STYLE[data.status]
      )}
    >
      <Handle type="target" position={Position.Top} id="top" className={HIDDEN_HANDLE} />
      <Handle type="target" position={Position.Bottom} id="bottom" className={HIDDEN_HANDLE} />
      <Handle type="target" position={Position.Left} id="left" className={HIDDEN_HANDLE} />

      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span
            className={cn(
              "h-2 w-2 rounded-full",
              data.selected ? "bg-[#8B7CF6]" : STATUS_DOT[data.status]
            )}
          />
          <span className="text-xs font-semibold text-ink">{data.label}</span>
        </div>
        {data.attempt > 1 ? (
          <span className="rounded bg-[#F5B14C]/18 px-1.5 py-0.5 font-mono text-xs text-[#F8CE88]">
            ×{data.attempt}
          </span>
        ) : null}
      </div>

      <div className="mt-1 flex items-center justify-between gap-3 text-xs text-ink-muted">
        <span className="capitalize">{data.status}</span>
        {data.durationMs !== null ? (
          <span className="font-mono text-ink-dim">{formatDuration(data.durationMs)}</span>
        ) : null}
      </div>

      <Handle type="source" position={Position.Right} id="right" className={HIDDEN_HANDLE} />
    </div>
  );
}

const nodeTypes = { sentinel: SentinelNode };

function latestRecordFor(
  trace: AgentExecutionRecord[],
  agentName: string
): AgentExecutionRecord | undefined {
  for (let i = trace.length - 1; i >= 0; i--) {
    if (trace[i].agent_name === agentName) return trace[i];
  }
  return undefined;
}

function edgeColor(status: AgentExecutionStatus, isSelected: boolean, isReplayActive: boolean): string {
  if (isReplayActive) return "#4FD8F5";
  if (isSelected) return "#8B7CF6";
  if (status === "completed") return "rgba(79,216,245,0.6)";
  if (status === "failed") return "#FF5470";
  if (status === "skipped") return "rgba(135,150,173,0.45)";
  return "rgba(135,150,173,0.4)";
}

interface AgentWorkflowGraphProps {
  analysis: AnalysisResponse;
  selectedAgent: string | null;
  replayActiveAgent?: string | null;
  onSelectAgent: (agentKey: string) => void;
}

export function AgentWorkflowGraph({
  analysis,
  selectedAgent,
  replayActiveAgent = null,
  onSelectAgent,
}: AgentWorkflowGraphProps) {
  const { nodes, edges } = useMemo(() => {
    const trace = analysis.execution_trace;
    const completedSet = new Set(analysis.completed_agents);
    const skippedSet = new Set(analysis.skipped_agents);
    const failedSet = new Set(analysis.failed_agents);

    const statusFor = (agentKey: string): AgentExecutionStatus => {
      const rec = latestRecordFor(trace, agentKey);
      if (rec) return rec.status;
      if (completedSet.has(agentKey)) return "completed";
      if (failedSet.has(agentKey)) return "failed";
      if (skippedSet.has(agentKey)) return "skipped";
      return "pending";
    };

    const makeNode = (
      id: string,
      label: string,
      x: number,
      y: number,
      opts: { isSupervisor?: boolean; isTerminal?: boolean } = {}
    ): Node<WorkflowNodeData> => {
      const rec = latestRecordFor(trace, id);
      return {
        id,
        type: "sentinel",
        position: { x, y },
        data: {
          label,
          agentKey: id,
          status: opts.isTerminal || opts.isSupervisor ? "completed" : statusFor(id),
          durationMs: rec?.duration_ms ?? null,
          attempt: rec?.attempt ?? 1,
          isSupervisor: opts.isSupervisor,
          isTerminal: opts.isTerminal,
          selected: selectedAgent === id || replayActiveAgent === id,
        },
      };
    };

    const builtNodes: Node<WorkflowNodeData>[] = [
      makeNode("start", "Start", -30, 224, { isTerminal: true }),
      makeNode("normalize_alert", "Normalize alert", 120, 210),
      makeNode("supervisor", "Supervisor", 468, 179, { isSupervisor: true }),

      // Upper specialist arc
      makeNode("triage_agent", "Triage agent", 145, 22),
      makeNode("investigation_agent", "Investigation", 355, 8),
      makeNode("ioc_extraction", "IOC extraction", 565, 8),
      makeNode("threat_intelligence_enrichment", "Threat intel", 775, 22),

      // Lower downstream arc
      makeNode("evidence_correlation", "Evidence corr.", 235, 396),
      makeNode("risk_assessment", "Risk assessment", 455, 412),
      makeNode("response_planning", "Response plan", 675, 396),

      makeNode("finalize", "Finalization", 770, 210),
      makeNode("end", "End", 998, 224, { isTerminal: true }),
    ];

    const upperSpecialists = [
      "triage_agent",
      "investigation_agent",
      "ioc_extraction",
      "threat_intelligence_enrichment",
    ];
    const lowerSpecialists = [
      "evidence_correlation",
      "risk_assessment",
      "response_planning",
    ];

    const builtEdges: Edge[] = [
      {
        id: "e-start-norm",
        source: "start",
        target: "normalize_alert",
        targetHandle: "left",
        type: "smoothstep",
        animated: replayActiveAgent === "normalize_alert",
        style: { stroke: "rgba(79,216,245,0.65)", strokeWidth: 1.5 },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#4FD8F5" },
      },
      {
        id: "e-norm-sup",
        source: "normalize_alert",
        sourceHandle: "right",
        target: "supervisor",
        targetHandle: "left",
        type: "smoothstep",
        animated: replayActiveAgent === "normalize_alert",
        style: {
          stroke: edgeColor(
            statusFor("normalize_alert"),
            selectedAgent === "normalize_alert",
            replayActiveAgent === "normalize_alert"
          ),
          strokeWidth: 1.6,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#4FD8F5" },
      },
      {
        id: "e-sup-fin",
        source: "supervisor",
        sourceHandle: "right",
        target: "finalize",
        targetHandle: "left",
        type: "smoothstep",
        animated: replayActiveAgent === "finalize",
        style: {
          stroke: edgeColor(
            statusFor("finalize"),
            selectedAgent === "finalize",
            replayActiveAgent === "finalize"
          ),
          strokeWidth: 1.6,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#4FD8F5" },
      },
      {
        id: "e-fin-end",
        source: "finalize",
        sourceHandle: "right",
        target: "end",
        type: "smoothstep",
        animated: replayActiveAgent === "finalize",
        style: { stroke: "rgba(79,216,245,0.65)", strokeWidth: 1.5 },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#4FD8F5" },
      },
      ...upperSpecialists.map((agentId) => {
        const st = statusFor(agentId);
        const isReplay = replayActiveAgent === agentId;
        const color = edgeColor(st, selectedAgent === agentId, isReplay);
        return {
          id: `e-sup-${agentId}`,
          source: "supervisor",
          sourceHandle: "src-top",
          target: agentId,
          targetHandle: "bottom",
          type: "default",
          animated: isReplay,
          style: {
            stroke: color,
            strokeWidth: isReplay || selectedAgent === agentId ? 2 : 1.3,
            strokeDasharray: st === "skipped" ? "5 5" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      }),
      ...lowerSpecialists.map((agentId) => {
        const st = statusFor(agentId);
        const isReplay = replayActiveAgent === agentId;
        const color = edgeColor(st, selectedAgent === agentId, isReplay);
        return {
          id: `e-sup-${agentId}`,
          source: "supervisor",
          sourceHandle: "src-bottom",
          target: agentId,
          targetHandle: "top",
          type: "default",
          animated: isReplay,
          style: {
            stroke: color,
            strokeWidth: isReplay || selectedAgent === agentId ? 2 : 1.3,
            strokeDasharray: st === "skipped" ? "5 5" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      }),
    ];

    return { nodes: builtNodes, edges: builtEdges };
  }, [analysis, selectedAgent, replayActiveAgent]);

  return (
    <div className="space-y-3">
      <div className="h-[460px] w-full overflow-hidden rounded-xl border border-line bg-canvas">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.14 }}
          nodesDraggable={false}
          nodesConnectable={false}
          proOptions={{ hideAttribution: true }}
          onNodeClick={(_event, node) => {
            if (node.id !== "start" && node.id !== "end") {
              onSelectAgent(node.id);
            }
          }}
        >
          <Background color="rgba(230,237,247,0.06)" gap={24} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="flex flex-wrap items-center gap-4 px-1 text-xs text-ink-muted">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#4FD8F5]" />
          Completed
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#8796AD]" />
          Skipped
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#FF5470]" />
          Failed
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#8B7CF6]" />
          Selected
        </span>
        <span className="ml-auto text-ink-dim">
          Animation plays only during manual replay
        </span>
      </div>
    </div>
  );
}
