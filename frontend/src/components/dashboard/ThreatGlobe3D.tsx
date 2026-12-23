import { Component, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import * as THREE from "three";
import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import type { GeoJSON } from "geojson";
import landAtlas from "world-atlas/land-110m.json";
import type { RiskClassification } from "@/types/sentinelx";

const GLOBE_RADIUS = 1.68;

const RISK_RIM_COLOR: Record<RiskClassification | "idle", string> = {
  idle: "#4FD8F5",
  low: "#2BD999",
  medium: "#F5B14C",
  high: "#F58A42",
  critical: "#FF5470",
};

function isWebGLAvailable(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const canvas = document.createElement("canvas");
    return Boolean(
      window.WebGLRenderingContext &&
        (canvas.getContext("webgl2") || canvas.getContext("webgl"))
    );
  } catch {
    return false;
  }
}

/**
 * Rasterize bundled Natural Earth 110m land geometry (world-atlas, Public Domain data)
 * onto an offscreen canvas so we can deterministically place dotted land points on a
 * Fibonacci sphere with zero network requests and zero random/fake markers.
 */
function buildLandPoints(sampleCount = 6200): Float32Array {
  const width = 512;
  const height = 256;
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) return new Float32Array(0);

  ctx.fillStyle = "#000000";
  ctx.fillRect(0, 0, width, height);
  ctx.fillStyle = "#ffffff";

  const topology = landAtlas as unknown as Topology<{ land: GeometryCollection }>;
  const landGeo = feature(topology, topology.objects.land) as GeoJSON;

  const projectRing = (ring: number[][]) => {
    ring.forEach((coord, idx) => {
      const lon = coord[0];
      const lat = coord[1];
      const x = ((lon + 180) / 360) * width;
      const y = ((90 - lat) / 180) * height;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.closePath();
  };

  const drawPolygon = (rings: number[][][]) => {
    ctx.beginPath();
    rings.forEach(projectRing);
    ctx.fill("evenodd");
  };

  if (landGeo.type === "FeatureCollection") {
    for (const f of landGeo.features) {
      const geom = f.geometry;
      if (!geom) continue;
      if (geom.type === "Polygon") {
        drawPolygon(geom.coordinates);
      } else if (geom.type === "MultiPolygon") {
        geom.coordinates.forEach(drawPolygon);
      }
    }
  } else if (landGeo.type === "Feature") {
    const geom = landGeo.geometry;
    if (geom.type === "Polygon") {
      drawPolygon(geom.coordinates);
    } else if (geom.type === "MultiPolygon") {
      geom.coordinates.forEach(drawPolygon);
    }
  }

  const image = ctx.getImageData(0, 0, width, height).data;
  const coords: number[] = [];
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));

  for (let i = 0; i < sampleCount; i++) {
    const yNorm = 1 - (i / (sampleCount - 1)) * 2;
    const latRad = Math.asin(Math.max(-1, Math.min(1, yNorm)));
    const radiusAtY = Math.sqrt(1 - yNorm * yNorm);
    const theta = goldenAngle * i;

    const xUnit = Math.cos(theta) * radiusAtY;
    const zUnit = Math.sin(theta) * radiusAtY;
    const lonRad = Math.atan2(zUnit, xUnit);

    const latDeg = (latRad * 180) / Math.PI;
    const lonDeg = (lonRad * 180) / Math.PI;

    const px = Math.min(width - 1, Math.max(0, Math.floor(((lonDeg + 180) / 360) * width)));
    const py = Math.min(height - 1, Math.max(0, Math.floor(((90 - latDeg) / 180) * height)));
    const pixelIdx = (py * width + px) * 4;

    if (image[pixelIdx] > 120) {
      const r = GLOBE_RADIUS + 0.008;
      coords.push(xUnit * r, yNorm * r, zUnit * r);
    }
  }

  return new Float32Array(coords);
}

const ATMOSPHERE_VERTEX = `
  varying vec3 vNormal;
  varying vec3 vViewPosition;
  void main() {
    vNormal = normalize(normalMatrix * normal);
    vec4 mvPosition = modelViewMatrix * vec4(position, 1.0);
    vViewPosition = -mvPosition.xyz;
    gl_Position = projectionMatrix * mvPosition;
  }
`;

const ATMOSPHERE_FRAGMENT = `
  uniform vec3 uColor;
  varying vec3 vNormal;
  varying vec3 vViewPosition;
  void main() {
    vec3 viewDir = normalize(vViewPosition);
    float rim = 1.0 - max(dot(vNormal, viewDir), 0.0);
    float intensity = pow(rim, 3.2) * 0.65;
    gl_FragColor = vec4(uColor, intensity);
  }
`;

function GlobeMesh({
  rimHex,
  animate,
}: {
  rimHex: string;
  animate: boolean;
}) {
  const groupRef = useRef<THREE.Group>(null);
  const landPositions = useMemo(() => buildLandPoints(6800), []);
  const landGeometry = useMemo(() => {
    const geom = new THREE.BufferGeometry();
    geom.setAttribute("position", new THREE.BufferAttribute(landPositions, 3));
    return geom;
  }, [landPositions]);

  const atmosphereUniforms = useMemo(
    () => ({
      uColor: { value: new THREE.Color(rimHex) },
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    []
  );

  useEffect(() => {
    atmosphereUniforms.uColor.value.set(rimHex);
  }, [rimHex, atmosphereUniforms]);

  useEffect(() => {
    return () => {
      landGeometry.dispose();
    };
  }, [landGeometry]);

  useFrame((_state, delta) => {
    if (!animate || !groupRef.current) return;
    if (typeof document !== "undefined" && document.hidden) return;
    groupRef.current.rotation.y += delta * 0.085;
  });

  return (
    <group ref={groupRef} rotation={[0.22, -1.2, 0.08]}>
      {/* Deep ocean sphere */}
      <mesh>
        <sphereGeometry args={[GLOBE_RADIUS, 48, 48]} />
        <meshStandardMaterial
          color="#060e1c"
          roughness={0.82}
          metalness={0.18}
        />
      </mesh>

      {/* Subtle graticule wireframe */}
      <mesh>
        <sphereGeometry args={[GLOBE_RADIUS + 0.002, 24, 16]} />
        <meshBasicMaterial
          color="#4FD8F5"
          wireframe
          transparent
          opacity={0.04}
        />
      </mesh>

      {/* Dotted Natural Earth landmass */}
      <points geometry={landGeometry}>
        <pointsMaterial
          color="#8FDFF5"
          size={0.022}
          sizeAttenuation
          transparent
          opacity={0.82}
          depthWrite={false}
        />
      </points>

      {/* Atmospheric Fresnel rim */}
      <mesh>
        <sphereGeometry args={[GLOBE_RADIUS * 1.07, 48, 48]} />
        <shaderMaterial
          vertexShader={ATMOSPHERE_VERTEX}
          fragmentShader={ATMOSPHERE_FRAGMENT}
          uniforms={atmosphereUniforms}
          transparent
          blending={THREE.AdditiveBlending}
          depthWrite={false}
        />
      </mesh>
    </group>
  );
}

class WebGLErrorBoundary extends Component<
  { fallback: ReactNode; children: ReactNode },
  { hasError: boolean }
> {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) return this.props.fallback;
    return this.props.children;
  }
}

function StaticGlobeFallback({ rimHex }: { rimHex: string }) {
  return (
    <div
      className="relative flex h-[280px] w-[280px] items-center justify-center rounded-full sm:h-[320px] sm:w-[320px]"
      style={{
        background: `radial-gradient(circle at 38% 32%, ${rimHex}22 0%, #0a1426 52%, #05080f 100%)`,
        boxShadow: `inset -12px -12px 32px rgba(0,0,0,0.65), 0 0 32px ${rimHex}22`,
        border: `1px solid ${rimHex}44`,
      }}
      role="img"
      aria-label="Static SentinelX globe fallback (WebGL unavailable)"
    >
      <svg className="h-full w-full opacity-55" viewBox="0 0 240 240" aria-hidden="true">
        <circle cx="120" cy="120" r="98" fill="none" stroke={rimHex} strokeOpacity="0.22" strokeWidth="1" />
        <ellipse cx="120" cy="120" rx="98" ry="30" fill="none" stroke="#8796AD" strokeOpacity="0.25" strokeWidth="0.8" />
        <ellipse cx="120" cy="84" rx="88" ry="20" fill="none" stroke="#8796AD" strokeOpacity="0.2" strokeWidth="0.8" />
        <ellipse cx="120" cy="156" rx="88" ry="20" fill="none" stroke="#8796AD" strokeOpacity="0.2" strokeWidth="0.8" />
        <ellipse cx="120" cy="120" rx="34" ry="98" fill="none" stroke="#8796AD" strokeOpacity="0.24" strokeWidth="0.8" />
        <ellipse cx="120" cy="120" rx="68" ry="98" fill="none" stroke="#8796AD" strokeOpacity="0.18" strokeWidth="0.8" />
      </svg>
    </div>
  );
}

export function ThreatGlobe3D({
  classification,
}: {
  classification?: RiskClassification | null;
}) {
  const rimHex = RISK_RIM_COLOR[classification ?? "idle"];
  const [webglOk, setWebglOk] = useState<boolean>(() => isWebGLAvailable());
  const [reducedMotion, setReducedMotion] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReducedMotion(mq.matches);
    const handler = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, []);

  const fallback = <StaticGlobeFallback rimHex={rimHex} />;

  if (!webglOk) return fallback;

  return (
    <WebGLErrorBoundary fallback={fallback}>
      <div className="relative h-[280px] w-[280px] sm:h-[320px] sm:w-[320px]">
        <Canvas
          camera={{ position: [0, 0, 4.65], fov: 44 }}
          dpr={[1, 2]}
          gl={{
            antialias: true,
            alpha: true,
            powerPreference: "high-performance",
          }}
          onCreated={({ gl }) => {
            gl.domElement.addEventListener("webglcontextlost", (event) => {
              event.preventDefault();
              setWebglOk(false);
            });
          }}
        >
          <ambientLight intensity={0.45} />
          <directionalLight position={[5, 3, 5]} intensity={1.15} color="#c8ecff" />
          <directionalLight position={[-4, -2, -4]} intensity={0.35} color="#8B7CF6" />
          <GlobeMesh rimHex={rimHex} animate={!reducedMotion} />
        </Canvas>
      </div>
    </WebGLErrorBoundary>
  );
}
