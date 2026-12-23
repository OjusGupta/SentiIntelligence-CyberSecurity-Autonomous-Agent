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

/**
 * Approved Stage 5 illuminated risk palette:
 * - Low: cyan (#00E5FF)
 * - Medium: amber (#FFB547)
 * - High: orange (#FF8C3A)
 * - Critical: red (#FF4567)
 */
const CLASSIFICATION_STROKE: Record<RiskClassification, { main: string; glow: string }> = {
  low: { main: "#00e5ff", glow: "rgba(0,229,255,0.48)" },
  medium: { main: "#ffb547", glow: "rgba(255,181,71,0.48)" },
  high: { main: "#ff8c3a", glow: "rgba(255,140,58,0.5)" },
  critical: { main: "#ff4567", glow: "rgba(255,69,103,0.56)" },
};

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
  const palette = CLASSIFICATION_STROKE[classification];

  return (
    <div
      className="relative flex h-52 w-52 shrink-0 items-center justify-center"
      style={{ filter: `drop-shadow(0 0 28px ${palette.glow})` }}
    >
      <svg className="h-52 w-52 -rotate-90" viewBox="0 0 176 176" aria-hidden="true">
        <defs>
          <radialGradient id={`sx-risk-bg-${classification}`} cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor={palette.main} stopOpacity="0.18" />
            <stop offset="100%" stopColor="#03050b" stopOpacity="0.0" />
          </radialGradient>
        </defs>

        {/* Ambient radial core */}
        <circle cx="88" cy="88" r="76" fill={`url(#sx-risk-bg-${classification})`} />

        {/* Outer technical tick ring */}
        <circle
          cx="88"
          cy="88"
          r="78"
          fill="none"
          stroke="rgba(139,233,255,0.2)"
          strokeWidth="1"
          strokeDasharray="3 6"
        />
        {/* Inner subtle track */}
        <circle
          cx="88"
          cy="88"
          r={radius}
          fill="none"
          stroke="rgba(139,233,255,0.14)"
          strokeWidth="13"
        />
        {/* Illuminated progress arc */}
        <circle
          cx="88"
          cy="88"
          r={radius}
          fill="none"
          stroke={palette.main}
          strokeWidth="13"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: "stroke-dashoffset 0.7s ease" }}
        />
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          className="font-mono text-[9px] font-semibold uppercase tracking-[0.2em]"
          style={{ color: palette.main }}
        >
          {classification}
        </span>
        <span className="font-display text-5xl font-bold tracking-tight text-ink">{clamped}</span>
        <span className="font-mono text-[10px] uppercase tracking-[0.16em] text-ink-dim">
          / 100
        </span>
      </div>
    </div>
  );
}

export function RiskFactorChart({ risk }: { risk: RiskAssessment }) {
  const data = [...risk.contributing_factors, ...risk.mitigating_factors].map((factor) => ({
    name: formatLabel(factor.factor),
    points: factor.points,
    reason: factor.reason,
  }));

  if (data.length === 0) {
    return (
      <p className="text-xs text-ink-muted">No scoring factors were recorded for this assessment.</p>
    );
  }

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={data}
          layout="vertical"
          margin={{ top: 6, right: 18, left: 6, bottom: 6 }}
        >
          <XAxis
            type="number"
            stroke="#5c749c"
            fontSize={11}
            tickLine={false}
            axisLine={{ stroke: "rgba(139,233,255,0.16)" }}
          />
          <YAxis
            type="category"
            dataKey="name"
            width={145}
            stroke="#8ea6cb"
            fontSize={11}
            tickLine={false}
            axisLine={false}
          />
          <ReferenceLine x={0} stroke="rgba(139,233,255,0.28)" />
          <Tooltip
            cursor={{ fill: "rgba(0,229,255,0.06)" }}
            contentStyle={{
              backgroundColor: "#070d1b",
              border: "1px solid rgba(139,233,255,0.24)",
              borderRadius: "10px",
              color: "#eaf3ff",
              fontSize: "12px",
            }}
            formatter={(value) => {
              const num = Number(value);
              return [num >= 0 ? `+${num} pts` : `${num} pts`, "Contribution"];
            }}
          />
          <Bar dataKey="points" radius={[0, 5, 5, 0]}>
            {data.map((entry) => (
              <Cell
                key={`${entry.name}-${entry.points}`}
                fill={entry.points >= 0 ? "#ff8c3a" : "#20e3a2"}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
