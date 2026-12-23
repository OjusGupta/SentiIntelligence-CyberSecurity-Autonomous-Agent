import type { RiskClassification } from "@/types/sentinelx";

const CORE_PALETTE: Record<
  RiskClassification | "idle",
  { main: string; secondary: string; glow: string; label: string }
> = {
  idle: {
    main: "#00e5ff",
    secondary: "#9b5cff",
    glow: "rgba(0,229,255,0.34)",
    label: "STANDBY CORE",
  },
  low: {
    main: "#00e5ff",
    secondary: "#20e3a2",
    glow: "rgba(0,229,255,0.32)",
    label: "LOW RISK",
  },
  medium: {
    main: "#ffb547",
    secondary: "#9b5cff",
    glow: "rgba(255,181,71,0.34)",
    label: "MEDIUM RISK",
  },
  high: {
    main: "#ff8c3a",
    secondary: "#ff4567",
    glow: "rgba(255,140,58,0.38)",
    label: "HIGH RISK",
  },
  critical: {
    main: "#ff4567",
    secondary: "#9b5cff",
    glow: "rgba(255,69,103,0.44)",
    label: "CRITICAL RISK",
  },
};

/**
 * 3D-style holographic wireframe globe with central illuminated SentinelX shield.
 * Purely decorative AI identity visualization — never represents live attacks,
 * geographic threats, or fabricated telemetry.
 */
export function HolographicCore({
  classification,
  score,
  alertId,
}: {
  classification?: RiskClassification | null;
  score?: number | null;
  alertId?: string | null;
}) {
  const mode = classification ?? "idle";
  const palette = CORE_PALETTE[mode];

  return (
    <div className="relative flex flex-col items-center justify-center py-2">
      <div
        className="relative flex h-64 w-64 items-center justify-center sm:h-72 sm:w-72"
        style={{ filter: `drop-shadow(0 0 32px ${palette.glow})` }}
      >
        {/* Outer rotating telemetry ring */}
        <svg
          className="animate-holo-spin absolute inset-0 h-full w-full"
          viewBox="0 0 300 300"
          aria-hidden="true"
        >
          <circle
            cx="150"
            cy="150"
            r="142"
            fill="none"
            stroke="rgba(139,233,255,0.14)"
            strokeWidth="1"
            strokeDasharray="3 7"
          />
          <circle
            cx="150"
            cy="150"
            r="134"
            fill="none"
            stroke={palette.main}
            strokeWidth="1.8"
            strokeDasharray="48 26 10 20 62 32"
            strokeLinecap="round"
            opacity="0.72"
          />
          <circle cx="150" cy="16" r="3.5" fill={palette.main} />
          <circle cx="284" cy="150" r="3" fill={palette.secondary} />
          <circle cx="150" cy="284" r="3" fill="#2684ff" />
        </svg>

        {/* Counter-rotating tilted orbital ring */}
        <svg
          className="animate-holo-spin-rev absolute inset-3 h-[calc(100%-1.5rem)] w-[calc(100%-1.5rem)]"
          viewBox="0 0 260 260"
          aria-hidden="true"
        >
          <ellipse
            cx="130"
            cy="130"
            rx="118"
            ry="44"
            fill="none"
            stroke={palette.secondary}
            strokeWidth="1.3"
            opacity="0.55"
            transform="rotate(-24 130 130)"
          />
          <ellipse
            cx="130"
            cy="130"
            rx="112"
            ry="38"
            fill="none"
            stroke="#00e5ff"
            strokeWidth="1"
            strokeDasharray="8 10"
            opacity="0.45"
            transform="rotate(32 130 130)"
          />
          <circle cx="24" cy="166" r="3" fill="#8be9ff" />
          <circle cx="236" cy="96" r="2.5" fill="#9b5cff" />
        </svg>

        {/* 3D wireframe globe + central illuminated SentinelX shield */}
        <svg
          className="relative h-48 w-48 sm:h-52 sm:w-52"
          viewBox="0 0 200 200"
          aria-hidden="true"
        >
          <defs>
            <radialGradient id="sx-globe-fill" cx="38%" cy="32%" r="65%">
              <stop offset="0%" stopColor={palette.main} stopOpacity="0.28" />
              <stop offset="48%" stopColor="#0b1d3d" stopOpacity="0.88" />
              <stop offset="100%" stopColor="#03050b" stopOpacity="0.96" />
            </radialGradient>
            <linearGradient id="sx-shield-core" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor={palette.main} />
              <stop offset="55%" stopColor="#2684ff" />
              <stop offset="100%" stopColor={palette.secondary} />
            </linearGradient>
          </defs>

          {/* Globe sphere */}
          <circle
            cx="100"
            cy="100"
            r="84"
            fill="url(#sx-globe-fill)"
            stroke={palette.main}
            strokeWidth="1.2"
            strokeOpacity="0.55"
          />

          {/* Latitude ellipses */}
          <ellipse cx="100" cy="100" rx="84" ry="26" fill="none" stroke="rgba(139,233,255,0.22)" strokeWidth="0.9" />
          <ellipse cx="100" cy="70" rx="74" ry="18" fill="none" stroke="rgba(139,233,255,0.16)" strokeWidth="0.8" />
          <ellipse cx="100" cy="130" rx="74" ry="18" fill="none" stroke="rgba(139,233,255,0.16)" strokeWidth="0.8" />

          {/* Longitude meridians */}
          <ellipse cx="100" cy="100" rx="28" ry="84" fill="none" stroke="rgba(139,233,255,0.22)" strokeWidth="0.9" />
          <ellipse cx="100" cy="100" rx="58" ry="84" fill="none" stroke="rgba(155,92,255,0.2)" strokeWidth="0.8" />
          <line x1="100" y1="16" x2="100" y2="184" stroke="rgba(139,233,255,0.2)" strokeWidth="0.8" />

          {/* Central SentinelX Shield */}
          <path
            d="M100 58 L130 70 V94 C130 116 116 135 100 142 C84 135 70 116 70 94 V70 Z"
            fill="rgba(7,13,27,0.88)"
            stroke="url(#sx-shield-core)"
            strokeWidth="2.4"
          />
          <path
            d="M100 68 L121 76.5 V93.5 C121 109.5 111 123 100 128.5 C89 123 79 109.5 79 93.5 V76.5 Z"
            fill="rgba(0,229,255,0.1)"
            stroke="rgba(139,233,255,0.45)"
            strokeWidth="1"
          />

          {/* Center readout inside shield */}
          <text
            x="100"
            y="99"
            textAnchor="middle"
            fill="#eaf3ff"
            fontSize={score !== null && score !== undefined ? "22" : "14"}
            fontWeight="700"
            fontFamily="Space Grotesk, Inter, sans-serif"
          >
            {score !== null && score !== undefined ? score : "SX"}
          </text>
          <text
            x="100"
            y="112"
            textAnchor="middle"
            fill={palette.main}
            fontSize="6.5"
            fontWeight="600"
            letterSpacing="1.2"
            fontFamily="JetBrains Mono, monospace"
          >
            {score !== null && score !== undefined ? "RISK / 100" : palette.label}
          </text>
        </svg>
      </div>

      <div className="mt-2 inline-flex items-center gap-2 rounded-full border border-line bg-navy/85 px-3.5 py-1 font-mono text-[10px] tracking-wider text-ink-dim">
        <span
          className="h-1.5 w-1.5 rounded-full"
          style={{ backgroundColor: palette.main, boxShadow: `0 0 8px ${palette.main}` }}
        />
        <span>
          {alertId
            ? `ACTIVE CONTEXT: ${alertId} • GLOBE IS DECORATIVE`
            : "DECORATIVE AI GLOBE • NOT LIVE THREAT TELEMETRY"}
        </span>
      </div>
    </div>
  );
}
