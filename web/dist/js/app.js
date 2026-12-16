// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Main application shell, routing, REST hydration, SSE live stream,
// keyboard shortcuts, command palette, and per-view error isolation.
import { ApiClient, TelemetryStream } from "./api.js";
import { renderAuthView } from "./auth_view.js";
import { clear, copyText, downloadText, el, isEditableTarget, setStyles, setText } from "./dom.js";
import { editionLabel, fmtBytes, fmtDurationSec, fmtTime, maskHost, themeLabel, titleCase, } from "./format.js";
import { createBrandMark, icon } from "./icons.js";
import { applyTone, toneLowerIsBetter } from "./polarity.js";
import { applyPrefsToDocument, loadPrefs, nextTheme, playAlertChime, savePrefs, sendDesktopNotification, } from "./prefs.js";
import { openProcessDrawer } from "./process_drawer.js";
import { createInitialState, createMaskers, pushSnapshotRings, resetSessionState, } from "./state.js";
import { APP_VERSION, SAMPLE_INTERVAL_OPTIONS, TIME_RANGES, } from "./types.js";
import { ADMIN_REQUIRED_HINT, ToastManager, card, closeAllOverlays, formatError, hasBlockingModal, hasOpenOverlay, notice, openCommandPalette, openShortcutsModal, pill, segmented, } from "./ui.js";
import { renderAlerts } from "./views/alerts.js";
import { renderAntigravity } from "./views/antigravity.js";
import { renderCpu } from "./views/cpu.js";
import { renderGuardrails } from "./views/guardrails.js";
import { renderMemory } from "./views/memory.js";
import { renderOverview } from "./views/overview.js";
import { renderProcesses } from "./views/processes.js";
import { renderSsd } from "./views/ssd.js";
import { renderStorage } from "./views/storage.js";
export const VIEW_LIST = [
    { id: "overview", title: "Overview", shortLabel: "Overview", shortcut: "1", iconName: "overview", group: "Monitor" },
    { id: "ssd", title: "SSD & Endurance", shortLabel: "SSD", shortcut: "2", iconName: "ssd", group: "Monitor" },
    { id: "antigravity", title: "Antigravity", shortLabel: "Agy", shortcut: "3", iconName: "antigravity", group: "Monitor" },
    { id: "memory", title: "Memory & Swap", shortLabel: "Memory", shortcut: "4", iconName: "memory", group: "Monitor" },
    { id: "cpu", title: "CPU & Thermals", shortLabel: "CPU", shortcut: "5", iconName: "cpu", group: "Monitor" },
    { id: "processes", title: "Processes", shortLabel: "Procs", shortcut: "6", iconName: "processes", group: "Monitor" },
    { id: "guardrails", title: "Guardrails & Cycling", shortLabel: "Guards", shortcut: "7", iconName: "guardrails", group: "Operate" },
    { id: "alerts", title: "Alerts & Audit", shortLabel: "Alerts", shortcut: "8", iconName: "alerts", group: "Operate" },
    { id: "storage", title: "Storage & Settings", shortLabel: "Storage", shortcut: "9", iconName: "storage", group: "Operate" },
];
const VIEW_RENDERERS = {
    overview: renderOverview,
    ssd: renderSsd,
    antigravity: renderAntigravity,
    memory: renderMemory,
    cpu: renderCpu,
    processes: renderProcesses,
    guardrails: renderGuardrails,
    alerts: renderAlerts,
    storage: renderStorage,
};
const LIVE_RERENDER_VIEWS = new Set(["overview", "ssd", "memory", "cpu"]);
function parseHashView() {
    try {
        const raw = (window.location?.hash ?? "").replace(/^#\/?/, "").trim();
        const found = VIEW_LIST.find((v) => v.id === raw);
        return found ? found.id : null;
    }
    catch {
        return null;
    }
}
export class AgyGuardApp {
    root;
    api;
    state;
    toasts;
    stream;
    onReload;
    refs = null;
    viewCleanups = [];
    closePalette = null;
    mediaQuery = null;
    onMediaChange;
    onKeyDown;
    onHashChange;
    authNotice = null;
    destroyed = false;
    refreshSeq = 0;
    rangeSeq = 0;
    constructor(root, opts = {}) {
        this.root = root;
        this.api = opts.api ?? new ApiClient();
        this.state = createInitialState(loadPrefs());
        this.toasts = new ToastManager(document.body);
        this.onReload =
            opts.onReload ??
                (() => {
                    window.location.reload();
                });
        const initialHash = parseHashView();
        if (initialHash)
            this.state.activeView = initialHash;
        this.api.setUnauthorizedHandler(() => {
            this.handleSessionLost("Your session expired. Sign in again to continue.");
        });
        this.stream = new TelemetryStream({
            onSnapshot: (snap) => this.handleSnapshot(snap),
            onAlert: (item) => this.handleAlertEvent(item),
            onStatus: (status, attempt) => this.handleStreamStatus(status, attempt),
            onHeartbeat: () => {
                this.state.lastHeartbeatMs = Date.now();
            },
            onDisconnectCheck: () => {
                void this.verifySessionOnDisconnect();
            },
        }, opts.streamBaseDelayMs ?? 1000);
        this.onMediaChange = () => {
            if (this.state.prefs.theme === "system") {
                applyPrefsToDocument(this.state.prefs);
                if (this.refs)
                    this.renderActiveView();
            }
        };
        this.onKeyDown = (ev) => this.handleGlobalKey(ev);
        this.onHashChange = () => {
            const next = parseHashView();
            if (next && next !== this.state.activeView && this.state.auth?.authenticated) {
                this.navigate(next);
            }
        };
    }
    async boot() {
        applyPrefsToDocument(this.state.prefs);
        if (typeof globalThis.matchMedia === "function") {
            this.mediaQuery = globalThis.matchMedia("(prefers-color-scheme: light)");
            this.mediaQuery.addEventListener?.("change", this.onMediaChange);
        }
        document.addEventListener("keydown", this.onKeyDown);
        window.addEventListener("hashchange", this.onHashChange);
        const [hzRes, authRes] = await Promise.allSettled([this.api.healthz(), this.api.authStatus()]);
        if (this.destroyed)
            return;
        if (hzRes.status === "fulfilled")
            this.state.healthz = hzRes.value;
        if (authRes.status === "fulfilled") {
            this.state.auth = authRes.value;
        }
        else {
            this.state.auth = null;
            this.authNotice = formatError(authRes.reason);
        }
        if (this.state.auth?.authenticated) {
            await this.enterAuthenticated();
        }
        else {
            this.showAuth();
        }
    }
    showAuth() {
        this.disposeView();
        this.refs = null;
        renderAuthView(this.root, {
            api: this.api,
            auth: this.state.auth,
            healthz: this.state.healthz,
            theme: this.state.prefs.theme,
            initialMessage: this.authNotice,
            onCycleTheme: () => {
                this.updatePrefs({ theme: nextTheme(this.state.prefs.theme) });
                this.showAuth();
            },
            onAuthenticated: async (res) => {
                this.authNotice = null;
                this.state.auth = {
                    authenticated: true,
                    role: res.role,
                    auth_mode: this.state.auth?.auth_mode ?? "token",
                    tls_enabled: this.state.auth?.tls_enabled ?? false,
                    expires_at_ms: res.expires_at_ms,
                    csrf_token: res.csrf_token,
                };
                await this.enterAuthenticated();
            },
        });
    }
    async enterAuthenticated() {
        this.mountShell();
        this.renderActiveView();
        this.stream.start();
        await this.refreshView(this.state.activeView);
    }
    handleSessionLost(message) {
        if (!this.state.auth?.authenticated)
            return;
        this.refreshSeq += 1;
        this.rangeSeq += 1;
        this.stream.stop();
        closeAllOverlays();
        this.api.clearSession();
        resetSessionState(this.state);
        this.authNotice = message;
        this.showAuth();
    }
    async verifySessionOnDisconnect() {
        try {
            const st = await this.api.authStatus();
            if (!st.authenticated) {
                this.handleSessionLost("Your session expired. Sign in again to continue.");
            }
        }
        catch {
            // Server temporarily unreachable; keep exponential backoff active.
        }
    }
    isAdmin() {
        return this.state.auth?.role === "admin";
    }
    getEdition() {
        return this.state.snapshot?.edition ?? this.state.healthz?.edition ?? null;
    }
    updatePrefs(patch) {
        this.state.prefs = { ...this.state.prefs, ...patch };
        savePrefs(this.state.prefs);
        applyPrefsToDocument(this.state.prefs);
        if (this.refs) {
            this.syncShell();
            this.renderActiveView();
        }
    }
    navigate(view, agyTab) {
        this.state.activeView = view;
        if (agyTab)
            this.state.agyTab = agyTab;
        this.state.mobileMenuOpen = false;
        try {
            if (window.location && window.location.hash !== `#${view}`) {
                window.location.hash = `#${view}`;
            }
        }
        catch {
            // Ignore hash restrictions.
        }
        this.syncShell();
        this.renderActiveView();
        void this.refreshView(view);
    }
    async setTimeRange(range) {
        const seq = ++this.rangeSeq;
        this.state.prefs = { ...this.state.prefs, timeRange: range };
        savePrefs(this.state.prefs);
        this.syncShell();
        try {
            const hist = await this.api.history(range);
            if (seq !== this.rangeSeq || this.destroyed || !this.state.auth?.authenticated)
                return;
            this.state.history = hist;
            this.renderActiveView();
        }
        catch (err) {
            if (seq !== this.rangeSeq || this.destroyed || !this.state.auth?.authenticated)
                return;
            this.toasts.show({ title: "Could not load history", message: formatError(err), tone: "crit" });
        }
    }
    async refreshView(view = this.state.activeView) {
        if (!this.state.auth?.authenticated || this.destroyed)
            return;
        const seq = ++this.refreshSeq;
        const isCurrent = () => seq === this.refreshSeq && !this.destroyed && Boolean(this.state.auth?.authenticated);
        const assign = (promise, apply) => promise.then((val) => {
            if (isCurrent())
                apply(val);
        });
        delete this.state.viewErrors[view];
        this.state.loadingViews.add(view);
        const range = this.state.prefs.timeRange;
        try {
            const tasks = [
                assign(this.api.snapshot(), (snap) => {
                    this.state.snapshot = snap;
                    pushSnapshotRings(this.state.rings, snap);
                }),
            ];
            if (view === "overview" || view === "memory" || view === "cpu") {
                tasks.push(assign(this.api.history(range), (h) => { this.state.history = h; }));
            }
            else if (view === "ssd") {
                tasks.push(assign(this.api.ssd(), (d) => { this.state.ssdDetail = d; }));
            }
            else if (view === "antigravity") {
                tasks.push(assign(this.api.antigravity(), (r) => { this.state.antigravity = r; }));
            }
            else if (view === "processes") {
                const f = this.state.processFilters;
                tasks.push(assign(this.api.processes({
                    category: f.category || undefined,
                    q: f.q || undefined,
                    sort: f.sort,
                    order: f.order,
                    limit: 250,
                    orphans_only: f.orphansOnly,
                }), (p) => { this.state.processes = p; }));
            }
            else if (view === "guardrails") {
                tasks.push(assign(this.api.policies(), (p) => { this.state.policies = p; }), assign(this.api.quarantine(), (q) => { this.state.quarantine = q; }));
            }
            else if (view === "alerts") {
                const af = this.state.alertFilters;
                tasks.push(assign(this.api.alerts({
                    state: af.state || undefined,
                    severity: af.severity || undefined,
                    category: af.category || undefined,
                }), (a) => { this.state.alerts = a; }), assign(this.api.audit(200, 0), (au) => { this.state.audit = au; }));
            }
            else if (view === "storage") {
                tasks.push(assign(this.api.storage(), (s) => { this.state.storage = s; }), assign(this.api.settings(), (s) => { this.state.settings = s.settings; }));
            }
            const settled = await Promise.allSettled(tasks);
            if (!isCurrent())
                return;
            const firstErr = settled.find((r) => r.status === "rejected");
            if (firstErr) {
                this.state.viewErrors[view] = formatError(firstErr.reason);
            }
        }
        finally {
            if (seq === this.refreshSeq)
                this.state.loadingViews.delete(view);
            if (isCurrent() && this.refs) {
                this.syncShell();
                if (this.state.activeView === view) {
                    this.renderActiveView();
                }
            }
        }
    }
    handleSnapshot(snap) {
        this.state.snapshot = snap;
        pushSnapshotRings(this.state.rings, snap);
        if (!this.refs)
            return;
        this.syncShell();
        const active = document.activeElement;
        const inMain = active !== null && active !== this.refs.main && this.refs.main.contains(active);
        const activeTag = active?.tagName?.toUpperCase() ?? "";
        const busyFocus = inMain &&
            (isEditableTarget(active) || activeTag === "SUMMARY" || activeTag === "DETAILS" || activeTag === "BUTTON");
        const busyChart = Boolean(this.refs.main.querySelector('[data-chart-active="true"]'));
        if (LIVE_RERENDER_VIEWS.has(this.state.activeView) && !busyFocus && !busyChart) {
            this.renderActiveView();
        }
    }
    handleAlertEvent(item) {
        const isCrit = item.severity === "critical";
        const { mask } = createMaskers(this.state);
        const safeTitle = mask(item.title);
        const safeSummary = mask(item.summary);
        this.toasts.show({
            title: safeTitle,
            message: safeSummary,
            tone: isCrit ? "crit" : item.severity === "warning" ? "warn" : "info",
            actionLabel: "View",
            onAction: () => this.navigate("alerts"),
        });
        if (this.state.prefs.alertChime) {
            playAlertChime(isCrit);
        }
        if (this.state.prefs.notifications) {
            sendDesktopNotification(`Antigravity Guard: ${safeTitle}`, safeSummary);
        }
    }
    handleStreamStatus(status, attempt) {
        this.state.streamStatus = status;
        this.state.streamAttempt = attempt;
        if (this.refs)
            this.syncShell();
    }
    togglePause() {
        if (this.stream.isPaused()) {
            this.stream.resume();
            this.toasts.show({ title: "Live stream resumed", tone: "info", durationMs: 2000 });
        }
        else {
            this.stream.pause();
            this.toasts.show({ title: "Live stream paused", tone: "neutral", durationMs: 2000 });
        }
    }
    async toggleMeetingGuard() {
        if (!this.isAdmin())
            return;
        const current = this.state.snapshot?.settings_summary.meeting_guard ?? this.state.policies?.meeting_guard ?? false;
        try {
            const updated = await this.api.updatePolicies({ meeting_guard: !current });
            this.state.policies = updated;
            if (this.state.snapshot) {
                this.state.snapshot.settings_summary.meeting_guard = updated.meeting_guard;
            }
            this.toasts.show({
                title: updated.meeting_guard ? "Meeting Guard on (0.75x)" : "Meeting Guard off",
                tone: "info",
            });
            this.syncShell();
            if (this.state.activeView === "guardrails")
                this.renderActiveView();
        }
        catch (err) {
            this.toasts.show({ title: "Could not toggle Meeting Guard", message: formatError(err), tone: "crit" });
        }
    }
    async runExport(format, redact, copyOnly = false) {
        try {
            const res = await this.api.exportReport(format, redact);
            if (res.sha256) {
                this.state.lastExportSha = { format, sha256: res.sha256, filename: res.filename };
            }
            if (copyOnly) {
                const ok = await copyText(res.text);
                const fmtLabel = format === "markdown" ? "Markdown" : format.toUpperCase();
                this.toasts.show({
                    title: ok ? `Copied ${fmtLabel} summary` : "Clipboard unavailable",
                    tone: ok ? "good" : "warn",
                });
            }
            else {
                downloadText(res.filename, res.text, res.contentType);
                this.toasts.show({
                    title: `Exported ${res.filename}`,
                    message: res.sha256 ? `SHA-256: ${res.sha256.slice(0, 16)}...` : undefined,
                    tone: "good",
                });
            }
            if (this.state.activeView === "alerts")
                this.renderActiveView();
        }
        catch (err) {
            this.toasts.show({ title: "Export failed", message: formatError(err), tone: "crit" });
        }
    }
    async signOut() {
        this.refreshSeq += 1;
        this.rangeSeq += 1;
        this.stream.stop();
        closeAllOverlays();
        try {
            await this.api.logout();
        }
        catch {
            // Clear local state regardless of network failure.
        }
        this.disposeView();
        this.toasts.clearAll();
        resetSessionState(this.state);
        this.onReload();
    }
    createViewContext() {
        return {
            state: this.state,
            api: this.api,
            isAdmin: () => this.isAdmin(),
            navigate: (v, tab) => this.navigate(v, tab),
            rerender: () => this.renderActiveView(),
            refreshView: (v) => this.refreshView(v),
            setTimeRange: (r) => this.setTimeRange(r),
            updatePrefs: (p) => this.updatePrefs(p),
            openProcess: (pid) => {
                openProcessDrawer(this.createViewContext(), pid);
            },
            toast: (opts) => this.toasts.show(opts),
            registerCleanup: (item) => {
                this.viewCleanups.push(typeof item === "function" ? item : () => item.destroy());
            },
            signOut: () => this.signOut(),
            runExport: (fmt, redact, copyOnly) => this.runExport(fmt, redact, copyOnly),
            getEdition: () => this.getEdition(),
            ...createMaskers(this.state),
        };
    }
    disposeView() {
        while (this.viewCleanups.length > 0) {
            try {
                this.viewCleanups.pop()?.();
            }
            catch {
                // Keep tearing down remaining handles.
            }
        }
    }
    renderActiveView() {
        if (!this.refs)
            return;
        const view = this.state.activeView;
        const prevActive = document.activeElement;
        const restoreProcSearch = view === "processes" && prevActive?.id === "agy-proc-search"
            ? { start: prevActive.selectionStart ?? null, end: prevActive.selectionEnd ?? null }
            : null;
        this.disposeView();
        const main = this.refs.main;
        clear(main);
        const err = this.state.viewErrors[view];
        if (err) {
            main.appendChild(notice("warn", "Partial refresh issue", err));
        }
        try {
            VIEW_RENDERERS[view](main, this.createViewContext());
            if (restoreProcSearch) {
                const nextInput = document.getElementById("agy-proc-search");
                if (nextInput) {
                    nextInput.focus();
                    if (restoreProcSearch.start !== null &&
                        restoreProcSearch.end !== null &&
                        typeof nextInput.setSelectionRange === "function") {
                        nextInput.setSelectionRange(restoreProcSearch.start, restoreProcSearch.end);
                    }
                }
            }
        }
        catch (renderErr) {
            clear(main);
            main.appendChild(card({ title: "Could not render this view", iconName: "crit" }, notice("crit", "Isolated view error", formatError(renderErr)), el("button", {
                cls: "btn btn-sm btn-primary",
                text: "Retry view",
                attrs: { type: "button" },
                on: { click: () => void this.refreshView(view) },
            })));
        }
    }
    mountShell() {
        clear(this.root);
        const brandMark = createBrandMark("healthy", 30);
        const brandSub = el("span", { cls: "rail-brand-sub", text: `v${APP_VERSION}` });
        const navButtons = new Map();
        const mobileButtons = new Map();
        const alertBadge = el("span", { cls: "rail-badge", styles: { display: "none" } });
        const nav = el("nav", { cls: "rail-nav", attrs: { "aria-label": "Primary navigation" } });
        let lastGroup = "";
        for (const meta of VIEW_LIST) {
            if (meta.group !== lastGroup) {
                lastGroup = meta.group;
                nav.appendChild(el("div", { cls: "rail-group-label", text: meta.group }));
            }
            const btn = el("button", {
                cls: "rail-item",
                title: `${meta.title} (${meta.shortcut})`,
                attrs: { type: "button" },
                on: { click: () => this.navigate(meta.id) },
            }, icon(meta.iconName), el("span", { cls: "rail-label", text: meta.title }), meta.id === "alerts" ? alertBadge : null, el("kbd", { cls: "rail-kbd", text: meta.shortcut }));
            navButtons.set(meta.id, btn);
            nav.appendChild(btn);
        }
        const rail = el("aside", { cls: "rail" }, el("div", { cls: "rail-head" }, el("button", {
            cls: "rail-brand",
            attrs: { type: "button", "aria-label": "Go to Overview" },
            on: { click: () => this.navigate("overview") },
        }, brandMark, el("span", { cls: "rail-brand-text" }, el("span", { cls: "rail-brand-name", text: "Antigravity Guard" }), brandSub)), el("button", {
            cls: "btn btn-ghost btn-icon btn-sm rail-collapse-btn",
            title: "Collapse sidebar ([)",
            attrs: { type: "button", "aria-label": "Collapse sidebar" },
            on: { click: () => this.updatePrefs({ railCollapsed: !this.state.prefs.railCollapsed }) },
        }, icon("chevronLeft", "icon-sm"))), nav, el("div", { cls: "rail-foot" }, el("div", { cls: "rail-foot-row" }, el("button", {
            cls: "btn btn-ghost btn-icon btn-sm rail-expand-btn",
            title: "Expand sidebar ([)",
            attrs: { type: "button", "aria-label": "Toggle sidebar" },
            on: { click: () => this.updatePrefs({ railCollapsed: !this.state.prefs.railCollapsed }) },
        }, icon("chevronRight", "icon-sm")), el("button", {
            cls: "btn btn-ghost btn-icon btn-sm",
            title: "Keyboard shortcuts (?)",
            attrs: { type: "button", "aria-label": "Keyboard shortcuts" },
            on: { click: () => openShortcutsModal() },
        }, icon("keyboard", "icon-sm")), el("button", {
            cls: "btn btn-ghost btn-sm",
            title: "Sign out",
            attrs: { type: "button", "aria-label": "Sign out" },
            on: { click: () => void this.signOut() },
        }, icon("logout", "icon-sm"), el("span", { cls: "rail-foot-label", text: "Sign out" })))));
        const railBackdrop = el("div", {
            cls: "rail-backdrop",
            on: {
                click: () => {
                    this.state.mobileMenuOpen = false;
                    this.syncShell();
                },
            },
        });
        const titleEl = el("h1", { cls: "topbar-title", text: "Overview" });
        const hostEl = el("div", { cls: "topbar-host", text: "Connecting..." });
        const liveText = el("span", { text: "Connecting" });
        const livePill = el("span", { cls: "live-pill" }, el("span", { cls: "live-dot" }), liveText);
        const roleSlot = el("span");
        const editionPill = pill(`v${APP_VERSION}`, "neutral", { small: true });
        editionPill.classList.add("topbar-edition");
        const budgetText = el("span", { cls: "budget-text", text: "— / —" });
        const budgetFill = el("div", { cls: "budget-micro-fill" });
        const budgetPill = el("button", {
            cls: "budget-pill",
            title: "Self-write budget today — click for Storage & Settings",
            attrs: { type: "button" },
            on: { click: () => this.navigate("storage") },
        }, el("span", { cls: "budget-micro-bar" }, budgetFill), budgetText);
        const maskBtn = el("button", {
            cls: "btn btn-icon btn-sm",
            title: "Toggle privacy mask (M)",
            attrs: { type: "button", "aria-label": "Toggle privacy mask" },
            on: { click: () => this.updatePrefs({ privacyMask: !this.state.prefs.privacyMask }) },
        }, icon("eye", "icon-sm"));
        const meetingBtn = el("button", {
            cls: "btn btn-icon btn-sm",
            title: "Toggle Meeting Guard (0.75x thresholds)",
            attrs: { type: "button", "aria-label": "Toggle Meeting Guard" },
            on: { click: () => void this.toggleMeetingGuard() },
        }, icon("focus", "icon-sm"));
        const pauseBtn = el("button", {
            cls: "btn btn-icon btn-sm",
            title: "Pause or resume live stream (P)",
            attrs: { type: "button", "aria-label": "Pause or resume stream" },
            on: { click: () => this.togglePause() },
        }, icon("pause", "icon-sm"));
        const refreshBtn = el("button", {
            cls: "btn btn-icon btn-sm",
            title: "Refresh view (R)",
            attrs: { type: "button", "aria-label": "Refresh view" },
            on: { click: () => void this.refreshView() },
        }, icon("refresh", "icon-sm"));
        const themeBtn = el("button", {
            cls: "btn btn-icon btn-sm",
            title: "Cycle theme (T)",
            attrs: { type: "button", "aria-label": "Cycle theme" },
            on: { click: () => this.updatePrefs({ theme: nextTheme(this.state.prefs.theme) }) },
        }, icon("moon", "icon-sm"));
        const cmdBtn = el("button", {
            cls: "cmd-trigger",
            attrs: { type: "button", "aria-label": "Open command palette" },
            on: { click: () => this.showCommandPalette() },
        }, icon("search", "icon-sm"), el("span", { cls: "cmd-trigger-label", text: "Search..." }), el("kbd", { cls: "kbd", text: "⌘K" }));
        const rangeSlot = el("div");
        const sampleSelect = el("select", {
            cls: "select select-sm",
            title: "Telemetry sample interval",
            attrs: { "aria-label": "Sample interval" },
            on: {
                change: async (_ev, target) => {
                    if (!this.isAdmin())
                        return;
                    const sec = Number(target.value);
                    try {
                        await this.api.updateSettings({ sample_interval_sec: sec });
                        if (this.state.snapshot)
                            this.state.snapshot.settings_summary.sample_interval_sec = sec;
                        this.toasts.show({ title: `Sample rate set to ${sec}s`, tone: "info" });
                    }
                    catch (err) {
                        this.toasts.show({ title: "Could not change sample rate", message: formatError(err), tone: "crit" });
                    }
                },
            },
        }, ...SAMPLE_INTERVAL_OPTIONS.map((sec) => el("option", { text: `${sec}s`, attrs: { value: String(sec) } })));
        const modeSlot = el("span");
        const lastSampleEl = el("span", { cls: "xsmall muted mono", text: "—" });
        const topbar = el("header", { cls: "topbar" }, el("div", { cls: "topbar-row" }, el("div", { cls: "topbar-left" }, el("button", {
            cls: "btn btn-icon btn-sm mobile-menu-btn",
            attrs: { type: "button", "aria-label": "Open navigation menu" },
            on: {
                click: () => {
                    this.state.mobileMenuOpen = !this.state.mobileMenuOpen;
                    this.syncShell();
                },
            },
        }, icon("menu", "icon-sm")), el("div", { cls: "topbar-title-wrap" }, titleEl, hostEl)), el("div", { cls: "topbar-actions" }, livePill, roleSlot, budgetPill, editionPill, cmdBtn, maskBtn, meetingBtn, pauseBtn, refreshBtn, themeBtn)), el("div", { cls: "topbar-sub" }, rangeSlot, el("div", { cls: "topbar-meta" }, el("label", { cls: "row xsmall muted", styles: { gap: "5px" } }, "Sample", sampleSelect), modeSlot, lastSampleEl)));
        const main = el("main", { cls: "main-content", id: "main-content" });
        // Compact mobile bottom nav (<= 900px)
        const mobileIds = ["overview", "ssd", "antigravity", "processes"];
        const mobileNav = el("nav", { cls: "mobile-nav", attrs: { "aria-label": "Mobile navigation" } }, ...mobileIds.map((id) => {
            const meta = VIEW_LIST.find((v) => v.id === id);
            const b = el("button", {
                cls: "mobile-nav-btn",
                attrs: { type: "button" },
                on: { click: () => this.navigate(id) },
            }, icon(meta.iconName), el("span", { text: meta.shortLabel }));
            mobileButtons.set(id, b);
            return b;
        }), el("button", {
            cls: "mobile-nav-btn",
            attrs: { type: "button" },
            on: {
                click: () => {
                    this.state.mobileMenuOpen = true;
                    this.syncShell();
                },
            },
        }, icon("menu"), el("span", { text: "More" })));
        const shell = el("div", { cls: "shell" }, rail, railBackdrop, el("div", { cls: "main-col" }, topbar, main), mobileNav);
        this.root.appendChild(shell);
        this.refs = {
            shell,
            brandMark,
            brandSub,
            navButtons,
            mobileButtons,
            alertBadge,
            titleEl,
            hostEl,
            livePill,
            liveText,
            roleSlot,
            editionPill,
            budgetPill,
            budgetText,
            budgetFill,
            maskBtn,
            meetingBtn,
            pauseBtn,
            themeBtn,
            rangeSlot,
            sampleSelect,
            modeSlot,
            lastSampleEl,
            main,
            cache: { roleKey: "", modeKey: "", rangeKey: "", maskKey: "", pauseKey: "", themeKey: "" },
        };
        this.syncShell();
    }
    syncShell() {
        const r = this.refs;
        if (!r)
            return;
        const { prefs, snapshot: snap, activeView, streamStatus, streamAttempt } = this.state;
        const isAdmin = this.isAdmin();
        r.shell.classList.toggle("is-collapsed", prefs.railCollapsed);
        r.shell.classList.toggle("is-mobile-open", this.state.mobileMenuOpen);
        const meta = VIEW_LIST.find((v) => v.id === activeView) ?? VIEW_LIST[0];
        setText(r.titleEl, meta.title);
        for (const [id, btn] of r.navButtons) {
            const isCurrent = id === activeView;
            btn.classList.toggle("is-active", isCurrent);
            if (isCurrent)
                btn.setAttribute("aria-current", "page");
            else
                btn.removeAttribute("aria-current");
        }
        for (const [id, btn] of r.mobileButtons) {
            btn.classList.toggle("is-active", id === activeView);
        }
        const ed = this.getEdition();
        const ver = snap?.version ?? this.state.healthz?.version ?? APP_VERSION;
        const edText = ed ? `${editionLabel(ed)} v${ver}` : `v${ver}`;
        setText(r.brandSub, edText);
        const edSpan = r.editionPill.lastElementChild;
        if (edSpan)
            setText(edSpan, edText);
        // Role badge for viewer (rebuild only when role changes)
        const roleKey = isAdmin ? "admin" : "viewer";
        if (r.cache.roleKey !== roleKey) {
            r.cache.roleKey = roleKey;
            clear(r.roleSlot);
            if (!isAdmin) {
                r.roleSlot.appendChild(pill("Read-only", "info", { small: true, title: "Signed in with viewer token" }));
            }
        }
        // Stream status pill
        const streamTone = streamStatus === "live"
            ? "good"
            : streamStatus === "reconnecting"
                ? "warn"
                : streamStatus === "paused"
                    ? "info"
                    : "neutral";
        const streamLabel = streamStatus === "live"
            ? "Live"
            : streamStatus === "paused"
                ? "Paused"
                : streamStatus === "reconnecting"
                    ? `Reconnecting (${streamAttempt})`
                    : streamStatus === "connecting"
                        ? "Connecting"
                        : "Offline";
        r.livePill.setAttribute("data-stream", streamStatus);
        applyTone(r.livePill, streamTone);
        setText(r.liveText, streamLabel);
        // Snapshot-driven fields
        if (snap) {
            r.brandMark.setAttribute("data-grade", snap.health.grade);
            const h = snap.host;
            setText(r.hostEl, `${maskHost(h.hostname, prefs.privacyMask)} · ${h.os_name} ${h.os_version} (${h.arch}) · up ${fmtDurationSec(h.uptime_sec)}`);
            const openCount = snap.alerts_summary.open_count;
            if (openCount > 0) {
                setStyles(r.alertBadge, { display: "inline-flex" });
                setText(r.alertBadge, String(openCount));
                applyTone(r.alertBadge, snap.alerts_summary.critical_open > 0 ? "crit" : "warn");
            }
            else {
                setStyles(r.alertBadge, { display: "none" });
            }
            const sb = snap.self_budget;
            const bTone = sb.memory_only ? "info" : sb.throttled ? "crit" : toneLowerIsBetter(sb.used_pct, 70, 95);
            applyTone(r.budgetPill, bTone);
            setText(r.budgetText, sb.memory_only ? "RAM only" : `${fmtBytes(sb.physical_bytes_today, 1)} / ${fmtBytes(sb.budget_bytes, 1)}`);
            setStyles(r.budgetFill, { width: `${Math.min(100, Math.max(0, sb.used_pct)).toFixed(1)}%` });
            r.meetingBtn.classList.toggle("is-active", snap.settings_summary.meeting_guard);
            const secStr = String(snap.settings_summary.sample_interval_sec);
            const hasOpt = Array.from(r.sampleSelect.children).some((opt) => opt.value === secStr);
            if (!hasOpt) {
                r.sampleSelect.appendChild(el("option", { text: `${secStr}s`, attrs: { value: secStr } }));
            }
            if (document.activeElement !== r.sampleSelect) {
                r.sampleSelect.value = secStr;
            }
            const modeKey = snap.settings_summary.guard_mode;
            if (r.cache.modeKey !== modeKey) {
                r.cache.modeKey = modeKey;
                clear(r.modeSlot);
                r.modeSlot.appendChild(pill(`Mode: ${titleCase(modeKey)}`, modeKey === "protect" ? "crit" : modeKey === "dry_run" ? "warn" : "neutral", { small: true }));
            }
            setText(r.lastSampleEl, `Updated ${fmtTime(snap.captured_at_ms)}`);
        }
        r.meetingBtn.disabled = !isAdmin;
        r.meetingBtn.title = !isAdmin ? ADMIN_REQUIRED_HINT : "Toggle Meeting Guard (0.75x thresholds)";
        r.sampleSelect.disabled = !isAdmin;
        r.sampleSelect.title = !isAdmin ? ADMIN_REQUIRED_HINT : "Telemetry sample interval";
        const maskKey = String(prefs.privacyMask);
        if (r.cache.maskKey !== maskKey) {
            r.cache.maskKey = maskKey;
            r.maskBtn.classList.toggle("is-active", prefs.privacyMask);
            r.maskBtn.replaceChildren(icon(prefs.privacyMask ? "eyeOff" : "eye", "icon-sm"));
        }
        const paused = this.stream.isPaused();
        const pauseKey = String(paused);
        if (r.cache.pauseKey !== pauseKey) {
            r.cache.pauseKey = pauseKey;
            r.pauseBtn.classList.toggle("is-active", paused);
            r.pauseBtn.replaceChildren(icon(paused ? "play" : "pause", "icon-sm"));
        }
        if (r.cache.themeKey !== prefs.theme) {
            r.cache.themeKey = prefs.theme;
            r.themeBtn.title = `Theme: ${themeLabel(prefs.theme)} (T)`;
            r.themeBtn.replaceChildren(icon(prefs.theme === "alabaster" ? "sun" : prefs.theme === "contrast" ? "contrast" : "moon", "icon-sm"));
        }
        // Time range segmented switcher (rebuild only when range changes)
        if (r.cache.rangeKey !== prefs.timeRange) {
            r.cache.rangeKey = prefs.timeRange;
            clear(r.rangeSlot);
            r.rangeSlot.appendChild(segmented(TIME_RANGES.map((tr) => ({ id: tr, label: tr })), prefs.timeRange, (next) => void this.setTimeRange(next), { ariaLabel: "History time range" }));
        }
    }
    showCommandPalette() {
        if (this.closePalette) {
            this.closePalette();
            return;
        }
        const isAdmin = this.isAdmin();
        const cmds = VIEW_LIST.map((v) => ({
            id: `view:${v.id}`,
            group: "Views",
            label: v.title,
            iconName: v.iconName,
            shortcut: v.shortcut,
            run: () => this.navigate(v.id),
        }));
        cmds.push({
            id: "act:scan",
            group: "Actions",
            label: "Run Antigravity scan",
            iconName: "refresh",
            disabled: !isAdmin,
            run: async () => {
                try {
                    this.state.antigravity = await this.api.scanAntigravity(false);
                    this.toasts.show({ title: "Antigravity scan complete", tone: "good" });
                    this.navigate("antigravity");
                }
                catch (err) {
                    this.toasts.show({ title: "Scan failed", message: formatError(err), tone: "crit" });
                }
            },
        }, {
            id: "act:verify",
            group: "Actions",
            label: "Verify audit SHA-256 chain",
            iconName: "check",
            run: async () => {
                try {
                    this.state.auditVerify = await this.api.verifyAudit();
                    this.toasts.show({
                        title: this.state.auditVerify.valid ? "Audit chain valid" : "Audit chain broken",
                        tone: this.state.auditVerify.valid ? "good" : "crit",
                    });
                    this.navigate("alerts");
                }
                catch (err) {
                    this.toasts.show({ title: "Verify failed", message: formatError(err), tone: "crit" });
                }
            },
        }, {
            id: "act:flush",
            group: "Actions",
            label: "Flush storage rollups now",
            iconName: "database",
            disabled: !isAdmin,
            run: async () => {
                try {
                    const res = await this.api.storageAction("flush");
                    this.toasts.show({ title: "Storage flushed", message: createMaskers(this.state).mask(res.message), tone: "good" });
                }
                catch (err) {
                    this.toasts.show({ title: "Flush failed", message: formatError(err), tone: "crit" });
                }
            },
        }, {
            id: "act:bench",
            group: "Actions",
            label: "Run write-amplification benchmark",
            iconName: "activity",
            disabled: !isAdmin,
            run: async () => {
                try {
                    const res = await this.api.storageAction("benchmark");
                    if (res.detail && "modes" in res.detail) {
                        this.state.lastBenchmark = res.detail;
                    }
                    this.toasts.show({ title: "Benchmark complete", message: createMaskers(this.state).mask(res.message), tone: "good" });
                    this.navigate("storage");
                }
                catch (err) {
                    this.toasts.show({ title: "Benchmark failed", message: formatError(err), tone: "crit" });
                }
            },
        }, {
            id: "act:exp-md",
            group: "Export",
            label: "Export redacted Markdown report",
            iconName: "download",
            run: () => this.runExport("markdown", true),
        }, {
            id: "act:exp-json",
            group: "Export",
            label: "Export redacted JSON report",
            iconName: "download",
            run: () => this.runExport("json", true),
        }, {
            id: "act:exp-csv",
            group: "Export",
            label: "Export redacted CSV report",
            iconName: "download",
            run: () => this.runExport("csv", true),
        }, {
            id: "pref:theme",
            group: "Preferences",
            label: "Cycle color theme",
            hint: this.state.prefs.theme,
            iconName: "sun",
            shortcut: "T",
            run: () => this.updatePrefs({ theme: nextTheme(this.state.prefs.theme) }),
        }, {
            id: "pref:mask",
            group: "Preferences",
            label: "Toggle privacy mask",
            hint: this.state.prefs.privacyMask ? "on" : "off",
            iconName: "eyeOff",
            shortcut: "M",
            run: () => this.updatePrefs({ privacyMask: !this.state.prefs.privacyMask }),
        }, {
            id: "pref:meeting",
            group: "Preferences",
            label: "Toggle Meeting Guard",
            iconName: "focus",
            disabled: !isAdmin,
            run: () => this.toggleMeetingGuard(),
        }, {
            id: "pref:density",
            group: "Preferences",
            label: "Toggle compact density",
            hint: this.state.prefs.density,
            iconName: "sliders",
            run: () => this.updatePrefs({ density: this.state.prefs.density === "compact" ? "comfortable" : "compact" }),
        }, {
            id: "pref:pause",
            group: "Preferences",
            label: this.stream.isPaused() ? "Resume live stream" : "Pause live stream",
            iconName: this.stream.isPaused() ? "play" : "pause",
            shortcut: "P",
            run: () => this.togglePause(),
        }, {
            id: "pref:keys",
            group: "Preferences",
            label: "Keyboard shortcuts",
            iconName: "keyboard",
            shortcut: "?",
            run: () => {
                openShortcutsModal();
            },
        }, {
            id: "auth:logout",
            group: "Session",
            label: "Sign out",
            iconName: "logout",
            run: () => this.signOut(),
        });
        // Live jump-to-process by name or PID
        const seen = new Map();
        const sources = [
            ...(this.state.processes?.processes ?? []),
            ...(this.state.snapshot?.top_writers ?? []),
            ...(this.state.snapshot?.top_memory ?? []),
            ...(this.state.snapshot?.top_cpu ?? []),
        ];
        for (const p of sources) {
            if (!seen.has(p.pid))
                seen.set(p.pid, p);
        }
        for (const p of Array.from(seen.values()).slice(0, 60)) {
            cmds.push({
                id: `proc:${p.pid}`,
                group: "Processes",
                label: p.name,
                hint: `PID ${p.pid} · ${fmtBytes(p.footprint_bytes)}`,
                keywords: `${p.pid} ${p.app_group} ${p.category}`,
                iconName: "processes",
                run: () => {
                    openProcessDrawer(this.createViewContext(), p.pid);
                },
            });
        }
        this.closePalette = openCommandPalette(cmds, () => {
            this.closePalette = null;
        });
    }
    handleGlobalKey(ev) {
        if (!this.state.auth?.authenticated)
            return;
        if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
            if (hasBlockingModal())
                return;
            ev.preventDefault();
            this.showCommandPalette();
            return;
        }
        if (ev.metaKey || ev.ctrlKey || ev.altKey)
            return;
        if (isEditableTarget(ev.target))
            return;
        if (hasOpenOverlay())
            return;
        const key = ev.key;
        const matchView = VIEW_LIST.find((v) => v.shortcut === key);
        if (matchView) {
            ev.preventDefault();
            this.navigate(matchView.id);
            return;
        }
        if (key === "/") {
            ev.preventDefault();
            if (this.state.activeView !== "processes") {
                this.navigate("processes");
            }
            document.getElementById("agy-proc-search")?.focus();
        }
        else if (key === "p" || key === "P") {
            this.togglePause();
        }
        else if (key === "r" || key === "R") {
            void this.refreshView();
        }
        else if (key === "m" || key === "M") {
            this.updatePrefs({ privacyMask: !this.state.prefs.privacyMask });
        }
        else if (key === "t" || key === "T") {
            this.updatePrefs({ theme: nextTheme(this.state.prefs.theme) });
        }
        else if (key === "[") {
            this.updatePrefs({ railCollapsed: !this.state.prefs.railCollapsed });
        }
        else if (key === "?") {
            openShortcutsModal();
        }
    }
    destroy() {
        this.destroyed = true;
        this.refreshSeq += 1;
        this.rangeSeq += 1;
        this.api.setUnauthorizedHandler(null);
        this.stream.stop();
        closeAllOverlays();
        this.closePalette?.();
        this.disposeView();
        this.toasts.destroy();
        document.removeEventListener("keydown", this.onKeyDown);
        window.removeEventListener("hashchange", this.onHashChange);
        this.mediaQuery?.removeEventListener?.("change", this.onMediaChange);
    }
}
