// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Typed REST and SSE client with in-memory CSRF token and zero token persistence.

import type {
  AlertItem,
  AlertState,
  AlertStateResponse,
  AlertsResponse,
  AntigravityReport,
  AuditResponse,
  AuditVerifyResponse,
  AuthStatus,
  CsrfResponse,
  CycleExecuteResponse,
  CyclePreflightResponse,
  ExclusionTarget,
  ExportFormat,
  ExportResult,
  GuardMode,
  HealthzResponse,
  HistoryResponse,
  LoginResponse,
  PoliciesResponse,
  PolicyUpdateItem,
  ProbeLogResponse,
  ProcessAction,
  ProcessActionResponse,
  ProcessDetailResponse,
  ProcessesResponse,
  QuarantineResponse,
  RemediateKind,
  RemediateResponse,
  RestoreResponse,
  RuntimeSettings,
  SettingsResponse,
  Snapshot,
  SsdDetailResponse,
  StorageAction,
  StorageActionResponse,
  StorageResponse,
  StreamStatus,
  TimeRange,
  UpdateComponentRequest,
  UpdateComponentResponse,
  WorkspaceApplyResponse,
  WorkspaceAuditResponse,
} from "./types.js";

export class ApiError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly retryAfterSec: number | null;

  constructor(status: number, errorCode: string, message: string, retryAfterSec: number | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.retryAfterSec = retryAfterSec;
  }
}

export interface ProcessQuery {
  category?: string;
  q?: string;
  sort?: string;
  order?: "asc" | "desc";
  limit?: number;
  orphans_only?: boolean;
}

export interface AlertQuery {
  state?: string;
  severity?: string;
  category?: string;
  limit?: number;
}

function buildQuery(params: Record<string, string | number | boolean | undefined>): string {
  const sp = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val === undefined || val === "") continue;
    sp.set(key, String(val));
  }
  const encoded = sp.toString();
  return encoded ? `?${encoded}` : "";
}

function parseRetryAfter(headerVal: string | null): number | null {
  if (!headerVal) return null;
  const parsed = Number.parseInt(headerVal, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

export class ApiClient {
  private csrfToken: string | null = null;
  private onUnauthorized: (() => void) | null = null;

  setCsrfToken(token: string | null | undefined): void {
    this.csrfToken = token ?? null;
  }

  getCsrfToken(): string | null {
    return this.csrfToken;
  }

  clearSession(): void {
    this.csrfToken = null;
  }

  setUnauthorizedHandler(handler: (() => void) | null): void {
    this.onUnauthorized = handler;
  }

  private async request<T>(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
    notifyUnauth = true,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    const init: RequestInit = {
      method,
      headers,
      credentials: "same-origin",
      cache: "no-store",
    };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
      if (this.csrfToken) {
        headers["X-CSRF-Token"] = this.csrfToken;
      }
      init.body = JSON.stringify(body ?? {});
    }

    const res = await fetch(path, init);
    if (!res.ok) {
      let errCode = `http_${res.status}`;
      let errMsg = `Request failed with HTTP ${res.status}`;
      try {
        const data = (await res.json()) as { error_code?: string; message?: string };
        if (typeof data?.error_code === "string") errCode = data.error_code;
        if (typeof data?.message === "string") errMsg = data.message;
      } catch {
        // Keep generic HTTP error message without leaking raw bodies.
      }
      const retryAfter = parseRetryAfter(res.headers.get("Retry-After"));
      if (res.status === 401 && notifyUnauth && this.onUnauthorized) {
        this.onUnauthorized();
      }
      throw new ApiError(res.status, errCode, errMsg, retryAfter);
    }
    if (res.status === 204) return undefined as T;
    const contentType = res.headers.get("Content-Type") ?? "";
    const rawText = await res.text();
    if (!rawText.trim()) return undefined as T;
    if (contentType && !contentType.toLowerCase().includes("json")) {
      throw new ApiError(res.status, "invalid_content_type", "Server returned a non-JSON response.");
    }
    try {
      return JSON.parse(rawText) as T;
    } catch {
      throw new ApiError(res.status, "invalid_json", "Server returned invalid JSON.");
    }
  }

  healthz(): Promise<HealthzResponse> {
    return this.request<HealthzResponse>("GET", "/healthz", undefined, false);
  }

  async authStatus(): Promise<AuthStatus> {
    const data = await this.request<AuthStatus>("GET", "/api/v1/auth/status", undefined, false);
    this.csrfToken = data.authenticated ? (data.csrf_token ?? null) : null;
    return data;
  }

  async fetchCsrf(): Promise<string> {
    const data = await this.request<CsrfResponse>("GET", "/api/v1/auth/csrf", undefined, false);
    this.csrfToken = data.csrf_token;
    return data.csrf_token;
  }

  async login(token: string): Promise<LoginResponse> {
    await this.fetchCsrf();
    const data = await this.request<LoginResponse>(
      "POST",
      "/api/v1/auth/login",
      { token },
      false,
    );
    this.csrfToken = data.csrf_token;
    return data;
  }

  async logout(): Promise<{ ok: boolean }> {
    try {
      return await this.request<{ ok: boolean }>("POST", "/api/v1/auth/logout", {}, false);
    } finally {
      this.clearSession();
    }
  }

  snapshot(): Promise<Snapshot> {
    return this.request<Snapshot>("GET", "/api/v1/snapshot");
  }

  history(range: TimeRange): Promise<HistoryResponse> {
    return this.request<HistoryResponse>("GET", `/api/v1/history${buildQuery({ range })}`);
  }

  ssd(): Promise<SsdDetailResponse> {
    return this.request<SsdDetailResponse>("GET", "/api/v1/ssd");
  }

  processes(query: ProcessQuery = {}): Promise<ProcessesResponse> {
    const qs = buildQuery({
      category: query.category,
      q: query.q,
      sort: query.sort ?? "phys_written_bytes",
      order: query.order ?? "desc",
      limit: query.limit ?? 250,
      orphans_only: query.orphans_only ? true : undefined,
    });
    return this.request<ProcessesResponse>("GET", `/api/v1/processes${qs}`);
  }

  processDetail(pid: number): Promise<ProcessDetailResponse> {
    return this.request<ProcessDetailResponse>("GET", `/api/v1/processes/${encodeURIComponent(String(pid))}`);
  }

  processAction(
    pid: number,
    payload: { action: ProcessAction; nice_delta?: number; dry_run?: boolean; reason?: string },
  ): Promise<ProcessActionResponse> {
    return this.request<ProcessActionResponse>(
      "POST",
      `/api/v1/processes/${encodeURIComponent(String(pid))}/action`,
      payload,
    );
  }

  antigravity(): Promise<AntigravityReport> {
    return this.request<AntigravityReport>("GET", "/api/v1/antigravity");
  }

  scanAntigravity(includeDeepSizes = false): Promise<AntigravityReport> {
    return this.request<AntigravityReport>("POST", "/api/v1/antigravity/scan", {
      include_deep_sizes: includeDeepSizes,
    });
  }

  probeLog(path: string, durationMs = 3000, intervalMs = 20): Promise<ProbeLogResponse> {
    return this.request<ProbeLogResponse>("POST", "/api/v1/antigravity/probe-log", {
      path,
      duration_ms: durationMs,
      interval_ms: intervalMs,
    });
  }

  updateComponent(payload: UpdateComponentRequest): Promise<UpdateComponentResponse> {
    return this.request<UpdateComponentResponse>("POST", "/api/v1/antigravity/update-component", {
      component: payload.component,
      dry_run: payload.dry_run ?? true,
    });
  }

  auditWorkspace(path: string): Promise<WorkspaceAuditResponse> {
    return this.request<WorkspaceAuditResponse>("POST", "/api/v1/workspace/audit", { path });
  }

  applyWorkspaceExclusions(
    path: string,
    target: ExclusionTarget,
    dryRun = true,
  ): Promise<WorkspaceApplyResponse> {
    return this.request<WorkspaceApplyResponse>("POST", "/api/v1/workspace/apply-exclusions", {
      path,
      target,
      dry_run: dryRun,
    });
  }

  remediate(payload: {
    kind: RemediateKind;
    paths: string[];
    compress?: boolean;
    dry_run?: boolean;
    reason?: string;
  }): Promise<RemediateResponse> {
    return this.request<RemediateResponse>("POST", "/api/v1/remediate", {
      kind: payload.kind,
      paths: payload.paths,
      compress: payload.compress ?? true,
      dry_run: payload.dry_run ?? true,
      reason: payload.reason ?? "",
    });
  }

  quarantine(): Promise<QuarantineResponse> {
    return this.request<QuarantineResponse>("GET", "/api/v1/quarantine");
  }

  restoreQuarantine(itemId: string, dryRun = false): Promise<RestoreResponse> {
    return this.request<RestoreResponse>(
      "POST",
      `/api/v1/quarantine/${encodeURIComponent(itemId)}/restore`,
      { dry_run: dryRun },
    );
  }

  cyclePreflight(pids: number[]): Promise<CyclePreflightResponse> {
    return this.request<CyclePreflightResponse>("POST", "/api/v1/cycle/preflight", { pids });
  }

  cycleExecute(payload: {
    pids: number[];
    dry_run?: boolean;
    force_if_busy?: boolean;
    reason?: string;
  }): Promise<CycleExecuteResponse> {
    return this.request<CycleExecuteResponse>("POST", "/api/v1/cycle/execute", {
      pids: payload.pids,
      dry_run: payload.dry_run ?? true,
      force_if_busy: payload.force_if_busy ?? false,
      reason: payload.reason ?? "",
    });
  }

  alerts(query: AlertQuery = {}): Promise<AlertsResponse> {
    const qs = buildQuery({
      state: query.state,
      severity: query.severity,
      category: query.category,
      limit: query.limit ?? 200,
    });
    return this.request<AlertsResponse>("GET", `/api/v1/alerts${qs}`);
  }

  setAlertState(
    alertId: string,
    state: AlertState,
    muteMinutes?: number,
  ): Promise<AlertStateResponse> {
    const body: { state: AlertState; mute_minutes?: number } = { state };
    if (muteMinutes !== undefined) body.mute_minutes = muteMinutes;
    return this.request<AlertStateResponse>(
      "POST",
      `/api/v1/alerts/${encodeURIComponent(alertId)}/state`,
      body,
    );
  }

  policies(): Promise<PoliciesResponse> {
    return this.request<PoliciesResponse>("GET", "/api/v1/policies");
  }

  updatePolicies(payload: {
    guard_mode?: GuardMode;
    meeting_guard?: boolean;
    policies?: PolicyUpdateItem[];
  }): Promise<PoliciesResponse> {
    return this.request<PoliciesResponse>("POST", "/api/v1/policies", payload);
  }

  audit(limit = 200, offset = 0): Promise<AuditResponse> {
    return this.request<AuditResponse>("GET", `/api/v1/audit${buildQuery({ limit, offset })}`);
  }

  verifyAudit(): Promise<AuditVerifyResponse> {
    return this.request<AuditVerifyResponse>("GET", "/api/v1/audit/verify");
  }

  storage(): Promise<StorageResponse> {
    return this.request<StorageResponse>("GET", "/api/v1/storage");
  }

  storageAction(action: StorageAction): Promise<StorageActionResponse> {
    return this.request<StorageActionResponse>("POST", "/api/v1/storage/action", { action });
  }

  settings(): Promise<SettingsResponse> {
    return this.request<SettingsResponse>("GET", "/api/v1/settings");
  }

  updateSettings(patch: Partial<RuntimeSettings>): Promise<SettingsResponse> {
    return this.request<SettingsResponse>("POST", "/api/v1/settings", patch);
  }

  async exportReport(format: ExportFormat, redact = true): Promise<ExportResult> {
    const qs = buildQuery({ format, redact });
    const res = await fetch(`/api/v1/export${qs}`, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!res.ok) {
      let errCode = `http_${res.status}`;
      let errMsg = `Export failed (HTTP ${res.status})`;
      try {
        const data = (await res.json()) as { error_code?: string; message?: string };
        if (typeof data?.error_code === "string") errCode = data.error_code;
        if (typeof data?.message === "string") errMsg = data.message;
      } catch {
        // Keep generic HTTP error message when response is not JSON.
      }
      if (res.status === 401 && this.onUnauthorized) this.onUnauthorized();
      throw new ApiError(res.status, errCode, errMsg, parseRetryAfter(res.headers.get("Retry-After")));
    }
    const text = await res.text();
    const sha256 = res.headers.get("X-Report-SHA256");
    const contentType = res.headers.get("Content-Type") ?? "text/plain; charset=utf-8";
    const ext = format === "markdown" ? "md" : format;
    const disp = res.headers.get("Content-Disposition") ?? "";
    const match = /filename="?([^";\r\n]+)"?/i.exec(disp);
    const filename = match ? match[1].replace(/[/\\]/g, "_") : `agy-guard-report.${ext}`;
    return { text, sha256, filename, contentType };
  }
}

export interface StreamHandlers {
  onSnapshot: (snap: Snapshot) => void;
  onAlert: (item: AlertItem) => void;
  onStatus: (status: StreamStatus, attempt: number) => void;
  onHeartbeat?: () => void;
  onDisconnectCheck?: () => void;
}

export class TelemetryStream {
  private source: EventSource | null = null;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private attempt = 0;
  private paused = false;
  private stopped = true;
  private readonly handlers: StreamHandlers;
  private readonly baseDelayMs: number;
  private readonly maxDelayMs: number;

  constructor(handlers: StreamHandlers, baseDelayMs = 1000, maxDelayMs = 30000) {
    this.handlers = handlers;
    this.baseDelayMs = baseDelayMs;
    this.maxDelayMs = maxDelayMs;
  }

  start(): void {
    this.stopped = false;
    this.paused = false;
    this.clearTimer();
    this.open();
  }

  pause(): void {
    this.paused = true;
    this.clearTimer();
    this.closeSource();
    this.handlers.onStatus("paused", this.attempt);
  }

  resume(): void {
    if (this.stopped) {
      this.start();
      return;
    }
    this.paused = false;
    this.attempt = 0;
    this.clearTimer();
    this.open();
  }

  stop(): void {
    this.stopped = true;
    this.paused = false;
    this.attempt = 0;
    this.clearTimer();
    this.closeSource();
    this.handlers.onStatus("offline", 0);
  }

  isPaused(): boolean {
    return this.paused;
  }

  getAttempt(): number {
    return this.attempt;
  }

  private clearTimer(): void {
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
  }

  private closeSource(): void {
    if (this.source) {
      this.source.close();
      this.source = null;
    }
  }

  private open(): void {
    this.closeSource();
    if (typeof EventSource === "undefined") {
      this.handlers.onStatus("offline", 0);
      return;
    }
    this.handlers.onStatus(this.attempt > 0 ? "reconnecting" : "connecting", this.attempt);
    const es = new EventSource("/api/v1/stream", { withCredentials: true });
    this.source = es;

    es.onopen = () => {
      this.attempt = 0;
      this.handlers.onStatus("live", 0);
    };

    es.addEventListener("snapshot", (ev: Event) => {
      try {
        const raw = (ev as MessageEvent<string>).data;
        const parsed = JSON.parse(raw) as Snapshot;
        this.attempt = 0;
        this.handlers.onSnapshot(parsed);
      } catch {
        // Ignore malformed frame and keep stream alive.
      }
    });

    es.addEventListener("alert", (ev: Event) => {
      try {
        const raw = (ev as MessageEvent<string>).data;
        const parsed = JSON.parse(raw) as AlertItem;
        this.handlers.onAlert(parsed);
      } catch {
        // Ignore malformed alert frame.
      }
    });

    es.addEventListener("heartbeat", () => {
      this.handlers.onHeartbeat?.();
    });

    es.onerror = () => {
      this.closeSource();
      if (this.stopped || this.paused) return;
      this.attempt += 1;
      const delay = Math.min(this.maxDelayMs, this.baseDelayMs * 2 ** Math.min(this.attempt - 1, 6));
      this.handlers.onStatus("reconnecting", this.attempt);
      this.handlers.onDisconnectCheck?.();
      if (this.stopped || this.paused) return;
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        if (!this.stopped && !this.paused) {
          this.open();
        }
      }, delay);
    };
  }
}
