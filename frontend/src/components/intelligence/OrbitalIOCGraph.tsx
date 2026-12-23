import type { IOC, IOCType } from "@/types/sentinelx";

const TYPE_COLOR: Record<IOCType, string> = {
  ipv4: "#4FD8F5",
  ipv6: "#5BA4F5",
  domain: "#8B7CF6",
  url: "#F5B14C",
  md5: "#2BD999",
  sha1: "#2BD999",
  sha256: "#FF5470",
};

/**
 * Orbital IOC relationship map built strictly from actual extracted IOCs.
 * Renders the full untruncated incident ID and positions labels clear of beams.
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
      <div className="flex h-72 items-center justify-center rounded-xl border border-dashed border-line bg-canvas text-xs text-ink-muted">
        No extracted indicators to map for this alert.
      </div>
    );
  }

  const cx = 280;
  const cy = 180;
  const orbitRx = 180;
  const orbitRy = 108;
  const centerHalfW = Math.max(58, Math.min(92, alertId.length * 4.8 + 18));

  return (
    <div className="relative flex flex-col items-center justify-center overflow-hidden rounded-xl border border-line bg-canvas p-3">
      <svg
        className="h-[340px] w-full max-w-[580px]"
        viewBox="0 0 560 360"
        role="img"
        aria-label="Orbital IOC relationship map"
      >
        <defs>
          <radialGradient id="sx-ioc-halo" cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor="rgba(79,216,245,0.22)" />
            <stop offset="100%" stopColor="rgba(5,8,15,0)" />
          </radialGradient>
        </defs>

        <circle cx={cx} cy={cy} r="132" fill="url(#sx-ioc-halo)" />

        {/* Calm orbital rings */}
        <ellipse
          cx={cx}
          cy={cy}
          rx={orbitRx}
          ry={orbitRy}
          fill="none"
          stroke="rgba(230,237,247,0.12)"
          strokeWidth="1"
          strokeDasharray="4 6"
        />
        <ellipse
          cx={cx}
          cy={cy}
          rx={orbitRx * 0.62}
          ry={orbitRy * 0.62}
          fill="none"
          stroke="rgba(139,124,246,0.18)"
          strokeWidth="1"
        />

        {/* Connection beams terminating cleanly at node perimeter */}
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
              stroke={isSelected ? "#8B7CF6" : color}
              strokeOpacity={isSelected ? 0.9 : 0.45}
              strokeWidth={isSelected ? 2 : 1.2}
              strokeDasharray={ioc.validation_status === "valid_external" ? undefined : "4 4"}
            />
          );
        })}

        {/* Central incident capsule — sized to never truncate alert_id */}
        <g>
          <rect
            x={cx - centerHalfW}
            y={cy - 26}
            width={centerHalfW * 2}
            height={52}
            rx={26}
            fill="#0B111C"
            stroke="#4FD8F5"
            strokeWidth="1.6"
          />
          <text
            x={cx}
            y={cy - 6}
            textAnchor="middle"
            fill="#8796AD"
            fontSize="10"
            fontFamily="IBM Plex Sans, sans-serif"
          >
            Incident
          </text>
          <text
            x={cx}
            y={cy + 11}
            textAnchor="middle"
            fill="#E6EDF7"
            fontSize="11.5"
            fontWeight="600"
            fontFamily="IBM Plex Mono, monospace"
          >
            {alertId}
          </text>
        </g>

        {/* Orbiting IOC nodes with labels placed cleanly clear of beams */}
        {iocs.map((ioc, index) => {
          const angle = (index / iocs.length) * Math.PI * 2 - Math.PI / 2;
          const x = cx + Math.cos(angle) * orbitRx;
          const y = cy + Math.sin(angle) * orbitRy;
          const color = TYPE_COLOR[ioc.type];
          const isSelected = selectedValue === ioc.normalized_value;
          const shortVal =
            ioc.normalized_value.length > 22
              ? `${ioc.normalized_value.slice(0, 20)}…`
              : ioc.normalized_value;
          const isUpperHalf = Math.sin(angle) < -0.15;
          const labelY = isUpperHalf ? -26 : 32;

          return (
            <g
              key={`node-${ioc.type}-${ioc.normalized_value}`}
              transform={`translate(${x}, ${y})`}
              className="cursor-pointer"
              onClick={() => onSelect(ioc)}
              tabIndex={0}
              role="button"
              aria-label={`Inspect ${ioc.type} indicator ${ioc.normalized_value}`}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onSelect(ioc);
                }
              }}
            >
              <circle
                r={isSelected ? 20 : 17}
                fill="#0B111C"
                stroke={isSelected ? "#8B7CF6" : color}
                strokeWidth={isSelected ? 2.4 : 1.5}
              />
              <text
                y="4"
                textAnchor="middle"
                fill={color}
                fontSize="8.5"
                fontWeight="600"
                fontFamily="IBM Plex Mono, monospace"
              >
                {ioc.type.toUpperCase()}
              </text>
              <rect
                x={-Math.max(44, shortVal.length * 3.7 + 10)}
                y={labelY - 12}
                width={Math.max(88, shortVal.length * 7.4 + 20)}
                height={18}
                rx={6}
                fill="#111A29"
                stroke="rgba(230,237,247,0.09)"
                strokeWidth="0.8"
              />
              <text
                y={labelY}
                textAnchor="middle"
                fill="#E6EDF7"
                fontSize="11"
                fontFamily="IBM Plex Mono, monospace"
              >
                {shortVal}
              </text>
            </g>
          );
        })}
      </svg>

      <div className="mt-1 flex w-full flex-wrap items-center justify-between gap-2 px-1 text-xs text-ink-muted">
        <span>Solid line = external · Dashed line = private or reserved</span>
        <span className="font-mono">{iocs.length} indicator(s)</span>
      </div>
    </div>
  );
}
