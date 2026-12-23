import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { fetchHealth } from "@/services/api/health";
import { getApiBaseUrl } from "@/services/api/client";
import type { AnalysisResponse, HealthResponse } from "@/types/sentinelx";

export type HealthStatus = "checking" | "online" | "offline";

export interface SessionRun {
  /** Monotonic run order in this browser session (1, 2, 3...) */
  runNumber: number;
  /** Run number for this specific alert_id (1, 2...) */
  alertRunNumber: number;
  /** True when the same alert_id was already analyzed earlier in this session */
  isRerun: boolean;
  /** Client ISO timestamp when this run completed */
  recordedAt: string;
  analysis: AnalysisResponse;
}

interface AnalysisContextValue {
  /** Raw responses in reverse chronological order (newest first) */
  analyses: AnalysisResponse[];
  /** Ordered run metadata matching each submitted analysis (newest first) */
  runs: SessionRun[];
  /** Latest run per unique alert_id (for deduplicated alert counts & donut) */
  latestRunByAlert: SessionRun[];
  activeAnalysis: AnalysisResponse | null;
  activeRun: SessionRun | null;
  setActiveAnalysis: (analysis: AnalysisResponse | null) => void;
  setActiveRun: (run: SessionRun | null) => void;
  addAnalysis: (analysis: AnalysisResponse) => void;
  clearSession: () => void;
  health: HealthResponse | null;
  healthStatus: HealthStatus;
  healthError: string | null;
  apiBaseUrl: string;
  refreshHealth: () => Promise<void>;
}

const AnalysisContext = createContext<AnalysisContextValue | null>(null);

export function AnalysisProvider({ children }: { children: ReactNode }) {
  const [runs, setRuns] = useState<SessionRun[]>([]);
  const [activeRun, setActiveRunState] = useState<SessionRun | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthStatus, setHealthStatus] = useState<HealthStatus>("checking");
  const [healthError, setHealthError] = useState<string | null>(null);
  const [apiBaseUrl, setApiBaseUrlState] = useState<string>(() => getApiBaseUrl());

  const refreshHealth = useCallback(async () => {
    setApiBaseUrlState(getApiBaseUrl());
    setHealthStatus("checking");
    try {
      const data = await fetchHealth();
      setHealth(data);
      setHealthStatus("online");
      setHealthError(null);
    } catch (err) {
      setHealth(null);
      setHealthStatus("offline");
      setHealthError(err instanceof Error ? err.message : "Backend health check failed.");
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
    const interval = window.setInterval(() => {
      void refreshHealth();
    }, 30000);
    return () => window.clearInterval(interval);
  }, [refreshHealth]);

  const addAnalysis = useCallback((analysis: AnalysisResponse) => {
    setRuns((prev) => {
      const runNumber = prev.length + 1;
      const priorForAlert = prev.filter((r) => r.analysis.alert_id === analysis.alert_id).length;
      const alertRunNumber = priorForAlert + 1;
      const nextRun: SessionRun = {
        runNumber,
        alertRunNumber,
        isRerun: alertRunNumber > 1,
        recordedAt: new Date().toISOString(),
        analysis,
      };
      setActiveRunState(nextRun);
      return [nextRun, ...prev];
    });
  }, []);

  const setActiveAnalysis = useCallback(
    (analysis: AnalysisResponse | null) => {
      if (!analysis) {
        setActiveRunState(null);
        return;
      }
      const match = runs.find((r) => r.analysis === analysis);
      if (match) {
        setActiveRunState(match);
      } else {
        setActiveRunState({
          runNumber: 0,
          alertRunNumber: 1,
          isRerun: false,
          recordedAt: new Date().toISOString(),
          analysis,
        });
      }
    },
    [runs]
  );

  const clearSession = useCallback(() => {
    setRuns([]);
    setActiveRunState(null);
  }, []);

  const analyses = useMemo(() => runs.map((r) => r.analysis), [runs]);

  const latestRunByAlert = useMemo(() => {
    const seen = new Set<string>();
    const result: SessionRun[] = [];
    // `runs` is newest-first, so the first occurrence of each alert_id is its latest run.
    for (const run of runs) {
      if (!seen.has(run.analysis.alert_id)) {
        seen.add(run.analysis.alert_id);
        result.push(run);
      }
    }
    return result;
  }, [runs]);

  return (
    <AnalysisContext.Provider
      value={{
        analyses,
        runs,
        latestRunByAlert,
        activeAnalysis: activeRun?.analysis ?? null,
        activeRun,
        setActiveAnalysis,
        setActiveRun: setActiveRunState,
        addAnalysis,
        clearSession,
        health,
        healthStatus,
        healthError,
        apiBaseUrl,
        refreshHealth,
      }}
    >
      {children}
    </AnalysisContext.Provider>
  );
}

export function useAnalysis(): AnalysisContextValue {
  const ctx = useContext(AnalysisContext);
  if (!ctx) {
    throw new Error("useAnalysis must be used within an AnalysisProvider.");
  }
  return ctx;
}
