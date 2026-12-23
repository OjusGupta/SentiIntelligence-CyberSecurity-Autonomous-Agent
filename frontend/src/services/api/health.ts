import { apiRequest } from "./client";
import type { HealthResponse } from "@/types/sentinelx";

export function fetchHealth(): Promise<HealthResponse> {
  return apiRequest<HealthResponse>("/health", { method: "GET" }, 5000);
}
