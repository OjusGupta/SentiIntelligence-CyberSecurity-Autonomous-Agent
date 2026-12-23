/** Centralized typed HTTP client for the SentinelX FastAPI backend. */

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";

export function getApiBaseUrl(): string {
  const fromStorage =
    typeof window !== "undefined" ? window.localStorage.getItem("sentinelx_api_base_url") : null;
  const raw = fromStorage?.trim() || (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim() || DEFAULT_API_BASE_URL;
  return raw.replace(/\/+$/, "");
}

export function setApiBaseUrl(url: string): void {
  if (typeof window === "undefined") return;
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!trimmed) {
    window.localStorage.removeItem("sentinelx_api_base_url");
  } else {
    window.localStorage.setItem("sentinelx_api_base_url", trimmed);
  }
}

export class ApiError extends Error {
  status: number;
  details?: unknown;

  constructor(message: string, status: number, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

interface ValidationErrorItem {
  loc?: Array<string | number>;
  msg?: string;
}

function extractErrorMessage(payload: unknown, fallback: string): string {
  if (!payload || typeof payload !== "object") return fallback;
  const detail = (payload as { detail?: unknown }).detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        const err = item as ValidationErrorItem;
        const loc = Array.isArray(err.loc) ? err.loc.slice(1).join(".") : "";
        return loc && err.msg ? `${loc}: ${err.msg}` : err.msg ?? "";
      })
      .filter(Boolean);
    if (messages.length > 0) return messages.join(" • ");
  }
  return fallback;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 15000
): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  const url = `${getApiBaseUrl()}${path}`;

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers ?? {}),
      },
    });

    const text = await response.text();
    let payload: unknown = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
    }

    if (!response.ok) {
      const msg = extractErrorMessage(payload, `Request failed with HTTP ${response.status}.`);
      throw new ApiError(msg, response.status, payload);
    }

    return payload as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError(`Request timed out after ${timeoutMs / 1000}s.`, 0);
    }
    throw new ApiError(
      `Unable to reach SentinelX backend at ${getApiBaseUrl()}. Confirm FastAPI is running and CORS is enabled.`,
      0
    );
  } finally {
    window.clearTimeout(timer);
  }
}
