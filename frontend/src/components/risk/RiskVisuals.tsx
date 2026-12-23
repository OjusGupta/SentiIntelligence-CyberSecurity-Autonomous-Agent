import {
  Bar,
  BarChart,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { RiskAssessment, RiskClassification } from "@/types/sentinelx";
import { formatLabel } from "@/utils/format";

const CLASSIFICATION_COLOR: Record<RiskClassification, string> = {
  low: "#2BD999",
  medium: "#F5B14C",
  high: "#F58A42",
  critical: "#FF5470",
};

/** Precision circular gauge with 20 tick marks and calm semantic illumination. */
export function RiskScoreGauge({
  score,
  classification,
}: {
  score: number;
  classification: RiskClassification;
}) {
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const dashOffset = circumference - (clamped / 100) * circumference;
  const color = CLASSIFICATION_COLOR[classification];

  const ticks = Array.from({ length: 20 }, (_, i) => {
    const angle = (i / 20) * Math.PI * 2 - Math.PI / 2;
    const isMajor = i % 5 === 0;
    const r1 = isMajor ? 74 : 76;
    const r2 = 82;
    return {
      x1: 90 + Math.cos(angle) * r1,
      y1: 90 + Math.sin(angle) * r1,
      x2: 90 + Math.cos(angle) * r2,
      y2: 90 + Math.sin(angle) * r2,
      isMajor,
    };
  });

  return (
    <div className="relative flex h-48 w-48 shrink-0 items-center justify-center">
      <svg className="h-48 w-48" viewBox="0 0 180 180" aria-hidden="true">
        {ticks.map((t, idx) => (
          <line
            key={idx}
            x1={t.x1}
            y1={t.y1}
            x2={t.x2}
            y2={t.y2}
            stroke={t.isMajor ? "rgba(230,237,247,0.35)" : "rgba(230,237,247,0.14)"}
            strokeWidth={t.isMajor ? 1.5 : 1}
          />
        ))}
        <circle
          cx="90"
          cy="90"
          r={radius}
          fill="none"
          stroke="rgba(230,237,247,0.1)"
          strokeWidth="11"
        />
        <circle
          cx="90"
          cy="90"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="11"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 90 90)"
          style={{
            transition: "stroke-dashoffset 0.55s ease",
            filter: classification === "critical" ? `drop-shadow(0 0 12px ${color})` : undefined,
          }}
        />
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-xs font-medium capitalize" style={{ color }}>
          {classification}
        </span>
        <span className="text-4xl font-semibold tracking-tight text-ink">{clamped}</span>
        <span className="font-mono text-xs text-ink-dim">/ 100</span>
      </div>
    </div>
  );
}

/** Waterfall chart stepping from base score through each signed factor to the clamped final score. */
export function RiskFactorChart({ risk }: { risk: RiskAssessment }) {
  const allFactors = [...risk.contributing_factors, ...risk.mitigating_factors];
  if (allFactors.length === 0) {
    return <p className="text-xs text-ink-muted">No scoring factors recorded.</p>;
  }

  let running = 0;
  const steps = allFactors.map((factor) => {
    const start = running;
    const end = running + factor.points;
    running = end;
    return {
      name: formatLabel(factor.factor),
      base: Math.min(start, end),
      delta: Math.abs(factor.points),
      signed: factor.points,
      fill: factor.points >= 0 ? "#F58A42" : "#2BD999",
    };
  });

  steps.push({
    name: "Final (clamped)",
    base: 0,
    delta: risk.score,
    signed: risk.score,
    fill: CLASSIFICATION_COLOR[risk.classification],
  });

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={steps} margin={{ top: 8, right: 12, left: -18, bottom: 8 }}>
          <XAxis
            dataKey="name"
            stroke="#8796AD"
            fontSize={11}
            tickLine={false}
            axisLine={{ stroke: "rgba(230,237,247,0.12)" }}
          />
          <YAxis
            stroke="#8796AD"
            fontSize={11}
            tickLine={false}
            axisLine={false}
          />
          <ReferenceLine y={0} stroke="rgba(230,237,247,0.28)" />
          <Tooltip
            cursor={{ fill: "rgba(79,216,245,0.06)" }}
            contentStyle={{
              backgroundColor: "#111A29",
              border: "1px solid rgba(230,237,247,0.14)",
              borderRadius: "8px",
              color: "#E6EDF7",
              fontSize: "12px",
            }}
            formatter={(_val, _name, item) => {
              const signed = (item?.payload as { signed: number })?.signed ?? 0;
              return [signed >= 0 ? `+${signed} pts` : `${signed} pts`, "Waterfall"];
            }}
          />
          <Bar dataKey="base" stackId="wf" fill="transparent" isAnimationActive={false} />
          <Bar dataKey="delta" stackId="wf" radius={[4, 4, 0, 0]}>
            {steps.map((entry) => (
              <Cell key={entry.name} fill={entry.fill} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
