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
}

const STATUS_STYLE: Record<AgentExecutionStatus, string> = {
  completed:
    "border-[#00e5ff]/55 bg-[#071f2e]/90 shadow-[0_0_20px_rgba(0,229,255,0.16)]",
  failed:
    "border-[#ff4567]/70 bg-[#230e19]/90 shadow-[0_0_24px_rgba(255,69,103,0.24)]",
  skipped: "border-slate-500/45 border-dashed bg-[#0b1528]/60 opacity-80",
  running:
    "border-[#2684ff]/70 bg-[#081c38]/90 shadow-[0_0_22px_rgba(38,132,255,0.24)]",
  pending: "border-line bg-[#0b1528]/75",
};

const STATUS_DOT: Record<AgentExecutionStatus, string> = {
  completed: "bg-[#00e5ff] shadow-[0_0_8px_#00e5ff]",
  failed: "bg-[#ff4567] shadow-[0_0_8px_#ff4567]",
  skipped: "bg-slate-400",
  running: "bg-[#2684ff] shadow-[0_0_8px_#2684ff]",
  pending: "bg-[#ffb547]",
};

function SentinelNode({ data }: NodeProps<Node<WorkflowNodeData>>) {
  if (data.isTerminal) {
    return (
      <div className="flex h-10 items-center justify-center rounded-full border border-[#00e5ff]/40 bg-[#070d1b]/95 px-5 font-mono text-[10px] font-semibold tracking-[0.2em] text-[#8be9ff] shadow-[0_0_16px_rgba(0,229,255,0.18)]">
        <Handle type="target" position={Position.Left} className="!bg-[#00e5ff]/70" />
        <span>{data.label}</span>
        <Handle type="source" position={Position.Right} className="!bg-[#00e5ff]/70" />
      </div>
    );
  }

  // Hexagonal central Supervisor Coordinator node
  if (data.isSupervisor) {
    return (
      <div
        className={cn(
          "relative flex h-[126px] w-[144px] flex-col items-center justify-center text-center transition-all",
          data.selected && "scale-105"
        )}
        style={{
          clipPath: "polygon(25% 4%, 75% 4%, 98% 50%, 75% 96%, 25% 96%, 2% 50%)",
          background: data.selected
            ? "linear-gradient(145deg, rgba(155,92,255,0.92), rgba(0,229,255,0.85))"
            : "linear-gradient(145deg, rgba(0,229,255,0.82), rgba(38,132,255,0.75), rgba(155,92,255,0.82))",
          padding: "2px",
          filter: data.selected
            ? "drop-shadow(0 0 24px rgba(155,92,255,0.55))"
            : "drop-shadow(0 0 22px rgba(0,229,255,0.38))",
        }}
      >
        <div
          className="flex h-full w-full flex-col items-center justify-center bg-[#061126] px-3"
          style={{ clipPath: "polygon(25% 4%, 75% 4%, 98% 50%, 75% 96%, 25% 96%, 2% 50%)" }}
        >
          <Handle type="target" position={Position.Left} id="left" className="!bg-[#00e5ff]" />
          <Handle type="target" position={Position.Top} id="top" className="!bg-[#00e5ff]" />
          <Handle type="source" position={Position.Top} id="src-top" className="!bg-[#00e5ff]" />
          <Handle type="source" position={Position.Bottom} id="src-bottom" className="!bg-[#9b5cff]" />
          <Handle type="source" position={Position.Right} id="right" className="!bg-[#00e5ff]" />
          <Cpu className="h-5 w-5 text-[#00e5ff] drop-shadow-[0_0_8px_#00e5ff]" />
          <span className="font-display mt-1 text-[11px] font-bold uppercase tracking-[0.12em] text-[#eaf3ff]">
            Supervisor
          </span>
          <span className="mt-0.5 font-mono text-[9px] uppercase tracking-wider text-[#8be9ff]">
            Coordinator
          </span>
        </div>
      </div>
    );
  }

  return (
    <div
      className={cn(
        "min-w-[168px] rounded-2xl border px-3.5 py-2.5 text-left backdrop-blur-md transition-all",
        data.selected
          ? "border-[#9b5cff] bg-[#1a1134]/95 shadow-[0_0_26px_rgba(155,92,255,0.42)] ring-1 ring-[#9b5cff]/70"
          : STATUS_STYLE[data.status]
      )}
    >
      <Handle type="target" position={Position.Top} id="top" className="!bg-[#00e5ff]/70" />
      <Handle type="target" position={Position.Bottom} id="bottom" className="!bg-[#9b5cff]/70" />
      <Handle type="target" position={Position.Left} id="left" className="!bg-[#00e5ff]/70" />

      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span
            className={cn(
              "h-2 w-2 rounded-full",
              data.selected ? "bg-[#9b5cff] shadow-[0_0_8px_#9b5cff]" : STATUS_DOT[data.status]
            )}
          />
          <span className="font-display text-[11px] font-semibold uppercase tracking-[0.07em] text-ink">
            {data.label}
          </span>
        </div>
        {data.attempt > 1 ? (
          <span className="rounded border border-[#ffb547]/45 bg-[#ffb547]/15 px-1 py-0.5 font-mono text-[9px] font-semibold text-[#ffd084]">
            ×{data.attempt}
          </span>
        ) : null}
      </div>

      <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[10px] text-ink-muted">
        <span className="uppercase tracking-wider">{data.status}</span>
        {data.durationMs !== null ? (
          <span className="text-[#8be9ff]/85">{formatDuration(data.durationMs)}</span>
        ) : null}
      </div>

      <Handle type="source" position={Position.Right} id="right" className="!bg-[#00e5ff]/70" />
      <Handle type="source" position={Position.Bottom} id="src-bottom" className="!bg-[#9b5cff]/70" />
      <Handle type="source" position={Position.Top} id="src-top" className="!bg-[#00e5ff]/70" />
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

function edgeColor(status: AgentExecutionStatus, isSelected: boolean): string {
  if (isSelected) return "#9b5cff";
  if (status === "completed") return "#00e5ff";
  if (status === "failed") return "#ff4567";
  if (status === "skipped") return "#64748b";
  return "#2684ff";
}

interface AgentWorkflowGraphProps {
  analysis: AnalysisResponse;
  selectedAgent: string | null;
  onSelectAgent: (agentKey: string) => void;
}

/**
 * Radial hexagonal multi-agent orchestration graph driven strictly by actual
 * execution_trace, supervisor_decisions, completed_agents, skipped_agents, and
 * failed_agents. Zero fabricated live activity.
 */
export function AgentWorkflowGraph({
  analysis,
  selectedAgent,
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
          selected: selectedAgent === id,
        },
      };
    };

    // Carefully spaced radial coordinates around Supervisor at (468, 178) — no crossing edges
    const builtNodes: Node<WorkflowNodeData>[] = [
      // Entry axis (left)
      makeNode("start", "START", -20, 222, { isTerminal: true }),
      makeNode("normalize_alert", "Normalize Alert", 130, 206),

      // Central Hexagonal Supervisor
      makeNode("supervisor", "Supervisor", 468, 178, { isSupervisor: true }),

      // Upper specialist arc
      makeNode("triage_agent", "Triage Agent", 150, 26),
      makeNode("investigation_agent", "Investigation", 355, 10),
      makeNode("ioc_extraction", "IOC Extraction", 560, 10),
      makeNode("threat_intelligence_enrichment", "Threat Intel", 765, 26),

      // Lower downstream arc
      makeNode("evidence_correlation", "Evidence Corr.", 235, 392),
      makeNode("risk_assessment", "Risk Assessment", 455, 412),
      makeNode("response_planning", "Response Plan", 675, 392),

      // Exit axis (right)
      makeNode("finalize", "Finalization", 765, 206),
      makeNode("end", "END", 990, 222, { isTerminal: true }),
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
        style: { stroke: "#00e5ff", strokeWidth: 1.6 },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#00e5ff" },
      },
      {
        id: "e-norm-sup",
        source: "normalize_alert",
        sourceHandle: "right",
        target: "supervisor",
        targetHandle: "left",
        type: "smoothstep",
        style: {
          stroke: edgeColor(statusFor("normalize_alert"), selectedAgent === "normalize_alert"),
          strokeWidth: 1.8,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: edgeColor(statusFor("normalize_alert"), selectedAgent === "normalize_alert"),
        },
      },
      {
        id: "e-sup-fin",
        source: "supervisor",
        sourceHandle: "right",
        target: "finalize",
        targetHandle: "left",
        type: "smoothstep",
        style: {
          stroke: edgeColor(statusFor("finalize"), selectedAgent === "finalize"),
          strokeWidth: 1.8,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: edgeColor(statusFor("finalize"), selectedAgent === "finalize"),
        },
      },
      {
        id: "e-fin-end",
        source: "finalize",
        sourceHandle: "right",
        target: "end",
        type: "smoothstep",
        style: { stroke: "#00e5ff", strokeWidth: 1.6 },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#00e5ff" },
      },
      ...upperSpecialists.map((agentId) => {
        const st = statusFor(agentId);
        const color = edgeColor(st, selectedAgent === agentId);
        return {
          id: `e-sup-${agentId}`,
          source: "supervisor",
          sourceHandle: "src-top",
          target: agentId,
          targetHandle: "bottom",
          type: "default",
          style: {
            stroke: color,
            strokeWidth: selectedAgent === agentId ? 2.2 : 1.45,
            strokeDasharray: st === "skipped" ? "5 5" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      }),
      ...lowerSpecialists.map((agentId) => {
        const st = statusFor(agentId);
        const color = edgeColor(st, selectedAgent === agentId);
        return {
          id: `e-sup-${agentId}`,
          source: "supervisor",
          sourceHandle: "src-bottom",
          target: agentId,
          targetHandle: "top",
          type: "default",
          style: {
            stroke: color,
            strokeWidth: selectedAgent === agentId ? 2.2 : 1.45,
            strokeDasharray: st === "skipped" ? "5 5" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      }),
    ];

    return { nodes: builtNodes, edges: builtEdges };
  }, [analysis, selectedAgent]);

  return (
    <div className="space-y-3">
      <div className="h-[480px] w-full overflow-hidden rounded-2xl border border-line bg-[#03050b]/92 shadow-[inset_0_0_48px_rgba(0,229,255,0.06)]">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.12 }}
          nodesDraggable={false}
          nodesConnectable={false}
          proOptions={{ hideAttribution: true }}
          onNodeClick={(_event, node) => {
            if (node.id !== "start" && node.id !== "end") {
              onSelectAgent(node.id);
            }
          }}
        >
          <Background color="rgba(0,229,255,0.12)" gap={24} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="flex flex-wrap items-center gap-4 px-1 font-mono text-[10px] uppercase tracking-wider text-ink-muted">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#00e5ff] shadow-[0_0_8px_#00e5ff]" />
          Completed
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-slate-400" />
          Skipped
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#ff4567] shadow-[0_0_8px_#ff4567]" />
          Failed
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#9b5cff] shadow-[0_0_8px_#9b5cff]" />
          Selected
        </span>
        <span className="ml-auto text-ink-dim">Radial layout • actual recorded execution only</span>
      </div>
    </div>
  );
}
