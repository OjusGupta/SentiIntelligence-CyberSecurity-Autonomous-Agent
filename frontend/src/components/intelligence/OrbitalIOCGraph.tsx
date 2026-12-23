import type { IOC, IOCType } from "@/types/sentinelx";
import { cn } from "@/utils/cn";

const TYPE_COLOR: Record<IOCType, string> = {
  ipv4: "#00e5ff",
  ipv6: "#2684ff",
  domain: "#9b5cff",
  url: "#ffb547",
  md5: "#20e3a2",
  sha1: "#20e3a2",
  sha256: "#ff4567",
};

/**
 * Orbital IOC relationship visualization built strictly from extracted IOCs.
 * Never invents external intelligence or fake connections.
 */
export function OrbitalIOCGraph({
  alertId,
  iocs,
  selectedValue,
  onSelect,
}: {
  alertId: string;
  iocs: IOC[];
  selectedValue: string | null;
  onSelect: (ioc: IOC) => void;
}) {
  if (iocs.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center rounded-2xl border border-dashed border-line bg-[#03050b]/60 text-xs text-ink-muted">
        No extracted IOCs to place on the orbital map.
      </div>
    );
  }

  const cx = 240;
  const cy = 165;
  const orbitRx = 168;
  const orbitRy = 104;

  return (
    <div className="relative flex items-center justify-center overflow-hidden rounded-2xl border border-line bg-[#03050b]/90 p-2 shadow-[inset_0_0_40px_rgba(0,229,255,0.05)]">
      <svg className="h-[320px] w-full max-w-[520px]" viewBox="0 0 480 330" role="img" aria-label="Orbital IOC relationship map">
        <defs>
          <radialGradient id="sx-ioc-center" cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor="rgba(0,229,255,0.3)" />
            <stop offset="100%" stopColor="rgba(11,21,40,0.9)" />
          </radialGradient>
        </defs>

        {/* Orbital ellipses */}
        <ellipse
          cx={cx}
          cy={cy}
          rx={orbitRx}
          ry={orbitRy}
          fill="none"
          stroke="rgba(0,229,255,0.18)"
          strokeWidth="1"
          strokeDasharray="5 6"
        />
        <ellipse
          cx={cx}
          cy={cy}
          rx={orbitRx * 0.62}
          ry={orbitRy * 0.62}
          fill="none"
          stroke="rgba(155,92,255,0.18)"
          strokeWidth="1"
        />

        {/* Connection beams from active alert to each actual extracted IOC */}
        {iocs.map((ioc, index) => {
          const angle = (index / iocs.length) * Math.PI * 2 - Math.PI / 2;
          const x = cx + Math.cos(angle) * orbitRx;
          const y = cy + Math.sin(angle) * orbitRy;
          const color = TYPE_COLOR[ioc.type];
          const isSelected = selectedValue === ioc.normalized_value;
          return (
            <line
              key={`line-${ioc.type}-${ioc.normalized_value}`}
              x1={cx}
              y1={cy}
              x2={x}
              y2={y}
              stroke={isSelected ? "#9b5cff" : color}
              strokeOpacity={isSelected ? 0.9 : 0.42}
              strokeWidth={isSelected ? 2 : 1.1}
              strokeDasharray={ioc.validation_status === "valid_external" ? undefined : "4 4"}
            />
          );
        })}

        {/* Central incident node */}
        <circle
          cx={cx}
          cy={cy}
          r="38"
          fill="url(#sx-ioc-center)"
          stroke="#00e5ff"
          strokeWidth="1.6"
        />
        <text
          x={cx}
          y={cy - 3}
          textAnchor="middle"
          fill="#8be9ff"
          fontSize="7.5"
          fontFamily="JetBrains Mono, monospace"
          letterSpacing="1"
        >
          INCIDENT
        </text>
        <text
          x={cx}
          y={cy + 10}
          textAnchor="middle"
          fill="#eaf3ff"
          fontSize="9"
          fontWeight="600"
          fontFamily="JetBrains Mono, monospace"
        >
          {alertId.slice(0, 12)}
        </text>

        {/* Orbiting IOC nodes */}
        {iocs.map((ioc, index) => {
          const angle = (index / iocs.length) * Math.PI * 2 - Math.PI / 2;
          const x = cx + Math.cos(angle) * orbitRx;
          const y = cy + Math.sin(angle) * orbitRy;
          const color = TYPE_COLOR[ioc.type];
          const isSelected = selectedValue === ioc.normalized_value;
          const shortVal =
            ioc.normalized_value.length > 18
              ? `${ioc.normalized_value.slice(0, 16)}…`
              : ioc.normalized_value;

          return (
            <g
              key={`node-${ioc.type}-${ioc.normalized_value}`}
              transform={`translate(${x}, ${y})`}
              className="cursor-pointer"
              onClick={() => onSelect(ioc)}
            >
              <circle
                r={isSelected ? 19 : 15}
                fill="#070d1b"
                stroke={isSelected ? "#9b5cff" : color}
                strokeWidth={isSelected ? 2.4 : 1.5}
              />
              <text
                y="3"
                textAnchor="middle"
                fill={color}
                fontSize="7"
                fontWeight="700"
                fontFamily="JetBrains Mono, monospace"
              >
                {ioc.type.toUpperCase()}
              </text>
              <text
                y="29"
                textAnchor="middle"
                fill="#eaf3ff"
                fontSize="8.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {shortVal}
              </text>
            </g>
          );
        })}
      </svg>

      {/* Subtle legend overlay */}
      <div className={cn("absolute bottom-2.5 left-3 right-3 flex flex-wrap items-center justify-between gap-2 font-mono text-[9px] uppercase tracking-wider text-ink-dim")}>
        <span>Solid = External • Dashed = Private/Reserved</span>
        <span>{iocs.length} extracted indicator(s)</span>
      </div>
    </div>
  );
}
