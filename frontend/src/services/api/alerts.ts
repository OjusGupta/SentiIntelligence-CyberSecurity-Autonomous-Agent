import { apiRequest } from "./client";
import type { AlertRequest, AnalysisResponse } from "@/types/sentinelx";

export function analyzeAlert(payload: AlertRequest): Promise<AnalysisResponse> {
  return apiRequest<AnalysisResponse>("/api/v1/alerts/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
