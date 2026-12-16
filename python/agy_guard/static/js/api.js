// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Typed REST and SSE client with in-memory CSRF token and zero token persistence.
export class ApiError extends Error {
    status;
    errorCode;
    retryAfterSec;
    constructor(status, errorCode, message, retryAfterSec = null) {
        super(message);
        this.name = "ApiError";
        this.status = status;
        this.errorCode = errorCode;
        this.retryAfterSec = retryAfterSec;
    }
}
function buildQuery(params) {
    const sp = new URLSearchParams();
    for (const [key, val] of Object.entries(params)) {
        if (val === undefined || val === "")
            continue;
        sp.set(key, String(val));
    }
    const encoded = sp.toString();
    return encoded ? `?${encoded}` : "";
}
function parseRetryAfter(headerVal) {
    if (!headerVal)
        return null;
    const parsed = Number.parseInt(headerVal, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}
export class ApiClient {
    csrfToken = null;
    onUnauthorized = null;
    setCsrfToken(token) {
        this.csrfToken = token ?? null;
    }
    getCsrfToken() {
        return this.csrfToken;
    }
    clearSession() {
        this.csrfToken = null;
    }
    setUnauthorizedHandler(handler) {
        this.onUnauthorized = handler;
    }
    async request(method, path, body, notifyUnauth = true) {
        const headers = {
            Accept: "application/json",
        };
        const init = {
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
                const data = (await res.json());
                if (typeof data?.error_code === "string")
                    errCode = data.error_code;
                if (typeof data?.message === "string")
                    errMsg = data.message;
            }
            catch {
                // Keep generic HTTP error message without leaking raw bodies.
            }
            const retryAfter = parseRetryAfter(res.headers.get("Retry-After"));
            if (res.status === 401 && notifyUnauth && this.onUnauthorized) {
                this.onUnauthorized();
            }
            throw new ApiError(res.status, errCode, errMsg, retryAfter);
        }
        if (res.status === 204)
            return undefined;
        const contentType = res.headers.get("Content-Type") ?? "";
        const rawText = await res.text();
        if (!rawText.trim())
            return undefined;
        if (contentType && !contentType.toLowerCase().includes("json")) {
            throw new ApiError(res.status, "invalid_content_type", "Server returned a non-JSON response.");
        }
        try {
            return JSON.parse(rawText);
        }
        catch {
            throw new ApiError(res.status, "invalid_json", "Server returned invalid JSON.");
        }
    }
    healthz() {
        return this.request("GET", "/healthz", undefined, false);
    }
    async authStatus() {
        const data = await this.request("GET", "/api/v1/auth/status", undefined, false);
        this.csrfToken = data.authenticated ? (data.csrf_token ?? null) : null;
        return data;
    }
    async fetchCsrf() {
        const data = await this.request("GET", "/api/v1/auth/csrf", undefined, false);
        this.csrfToken = data.csrf_token;
        return data.csrf_token;
    }
    async login(token) {
        await this.fetchCsrf();
        const data = await this.request("POST", "/api/v1/auth/login", { token }, false);
        this.csrfToken = data.csrf_token;
        return data;
    }
    async logout() {
        try {
            return await this.request("POST", "/api/v1/auth/logout", {}, false);
        }
        finally {
            this.clearSession();
        }
    }
    snapshot() {
        return this.request("GET", "/api/v1/snapshot");
    }
    history(range) {
        return this.request("GET", `/api/v1/history${buildQuery({ range })}`);
    }
    ssd() {
        return this.request("GET", "/api/v1/ssd");
    }
    processes(query = {}) {
        const qs = buildQuery({
            category: query.category,
            q: query.q,
            sort: query.sort ?? "phys_written_bytes",
            order: query.order ?? "desc",
            limit: query.limit ?? 250,
            orphans_only: query.orphans_only ? true : undefined,
        });
        return this.request("GET", `/api/v1/processes${qs}`);
    }
    processDetail(pid) {
        return this.request("GET", `/api/v1/processes/${encodeURIComponent(String(pid))}`);
    }
    processAction(pid, payload) {
        return this.request("POST", `/api/v1/processes/${encodeURIComponent(String(pid))}/action`, payload);
    }
    antigravity() {
        return this.request("GET", "/api/v1/antigravity");
    }
    scanAntigravity(includeDeepSizes = false) {
        return this.request("POST", "/api/v1/antigravity/scan", {
            include_deep_sizes: includeDeepSizes,
        });
    }
    probeLog(path, durationMs = 3000, intervalMs = 20) {
        return this.request("POST", "/api/v1/antigravity/probe-log", {
            path,
            duration_ms: durationMs,
            interval_ms: intervalMs,
        });
    }
    updateComponent(payload) {
        return this.request("POST", "/api/v1/antigravity/update-component", {
            component: payload.component,
            dry_run: payload.dry_run ?? true,
        });
    }
    auditWorkspace(path) {
        return this.request("POST", "/api/v1/workspace/audit", { path });
    }
    applyWorkspaceExclusions(path, target, dryRun = true) {
        return this.request("POST", "/api/v1/workspace/apply-exclusions", {
            path,
            target,
            dry_run: dryRun,
        });
    }
    remediate(payload) {
        return this.request("POST", "/api/v1/remediate", {
            kind: payload.kind,
            paths: payload.paths,
            compress: payload.compress ?? true,
            dry_run: payload.dry_run ?? true,
            reason: payload.reason ?? "",
        });
    }
    quarantine() {
        return this.request("GET", "/api/v1/quarantine");
    }
    restoreQuarantine(itemId, dryRun = false) {
        return this.request("POST", `/api/v1/quarantine/${encodeURIComponent(itemId)}/restore`, { dry_run: dryRun });
    }
    cyclePreflight(pids) {
        return this.request("POST", "/api/v1/cycle/preflight", { pids });
    }
    cycleExecute(payload) {
        return this.request("POST", "/api/v1/cycle/execute", {
            pids: payload.pids,
            dry_run: payload.dry_run ?? true,
            force_if_busy: payload.force_if_busy ?? false,
            reason: payload.reason ?? "",
        });
    }
    alerts(query = {}) {
        const qs = buildQuery({
            state: query.state,
            severity: query.severity,
            category: query.category,
            limit: query.limit ?? 200,
        });
        return this.request("GET", `/api/v1/alerts${qs}`);
    }
    setAlertState(alertId, state, muteMinutes) {
        const body = { state };
        if (muteMinutes !== undefined)
            body.mute_minutes = muteMinutes;
        return this.request("POST", `/api/v1/alerts/${encodeURIComponent(alertId)}/state`, body);
    }
    policies() {
        return this.request("GET", "/api/v1/policies");
    }
    updatePolicies(payload) {
        return this.request("POST", "/api/v1/policies", payload);
    }
    audit(limit = 200, offset = 0) {
        return this.request("GET", `/api/v1/audit${buildQuery({ limit, offset })}`);
    }
    verifyAudit() {
        return this.request("GET", "/api/v1/audit/verify");
    }
    storage() {
        return this.request("GET", "/api/v1/storage");
    }
    storageAction(action) {
        return this.request("POST", "/api/v1/storage/action", { action });
    }
    settings() {
        return this.request("GET", "/api/v1/settings");
    }
    updateSettings(patch) {
        return this.request("POST", "/api/v1/settings", patch);
    }
    async exportReport(format, redact = true) {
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
                const data = (await res.json());
                if (typeof data?.error_code === "string")
                    errCode = data.error_code;
                if (typeof data?.message === "string")
                    errMsg = data.message;
            }
            catch {
                // Keep generic HTTP error message when response is not JSON.
            }
            if (res.status === 401 && this.onUnauthorized)
                this.onUnauthorized();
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
export class TelemetryStream {
    source = null;
    retryTimer = null;
    attempt = 0;
    paused = false;
    stopped = true;
    handlers;
    baseDelayMs;
    maxDelayMs;
    constructor(handlers, baseDelayMs = 1000, maxDelayMs = 30000) {
        this.handlers = handlers;
        this.baseDelayMs = baseDelayMs;
        this.maxDelayMs = maxDelayMs;
    }
    start() {
        this.stopped = false;
        this.paused = false;
        this.clearTimer();
        this.open();
    }
    pause() {
        this.paused = true;
        this.clearTimer();
        this.closeSource();
        this.handlers.onStatus("paused", this.attempt);
    }
    resume() {
        if (this.stopped) {
            this.start();
            return;
        }
        this.paused = false;
        this.attempt = 0;
        this.clearTimer();
        this.open();
    }
    stop() {
        this.stopped = true;
        this.paused = false;
        this.attempt = 0;
        this.clearTimer();
        this.closeSource();
        this.handlers.onStatus("offline", 0);
    }
    isPaused() {
        return this.paused;
    }
    getAttempt() {
        return this.attempt;
    }
    clearTimer() {
        if (this.retryTimer !== null) {
            clearTimeout(this.retryTimer);
            this.retryTimer = null;
        }
    }
    closeSource() {
        if (this.source) {
            this.source.close();
            this.source = null;
        }
    }
    open() {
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
        es.addEventListener("snapshot", (ev) => {
            try {
                const raw = ev.data;
                const parsed = JSON.parse(raw);
                this.attempt = 0;
                this.handlers.onSnapshot(parsed);
            }
            catch {
                // Ignore malformed frame and keep stream alive.
            }
        });
        es.addEventListener("alert", (ev) => {
            try {
                const raw = ev.data;
                const parsed = JSON.parse(raw);
                this.handlers.onAlert(parsed);
            }
            catch {
                // Ignore malformed alert frame.
            }
        });
        es.addEventListener("heartbeat", () => {
            this.handlers.onHeartbeat?.();
        });
        es.onerror = () => {
            this.closeSource();
            if (this.stopped || this.paused)
                return;
            this.attempt += 1;
            const delay = Math.min(this.maxDelayMs, this.baseDelayMs * 2 ** Math.min(this.attempt - 1, 6));
            this.handlers.onStatus("reconnecting", this.attempt);
            this.handlers.onDisconnectCheck?.();
            if (this.stopped || this.paused)
                return;
            this.retryTimer = setTimeout(() => {
                this.retryTimer = null;
                if (!this.stopped && !this.paused) {
                    this.open();
                }
            }, delay);
        };
    }
}
