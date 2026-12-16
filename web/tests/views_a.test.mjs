// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FakeEvent, findByText, findByTextContains, flush, installHarness, jsonResponse } from "./helpers/dom_harness.mjs";
import { makeAntigravityReport, makeDefaultRouter, makeHistory, makeSnapshot, makeSsdDetail } from "./helpers/sample_data.mjs";
import { ApiClient } from "../dist/js/api.js";
import { el } from "../dist/js/dom.js";
import { createInitialState, createMaskers, pushSnapshotRings } from "../dist/js/state.js";
import { renderOverview } from "../dist/js/views/overview.js";
import { renderSsd } from "../dist/js/views/ssd.js";
import { renderAntigravity } from "../dist/js/views/antigravity.js";
import { renderMemory } from "../dist/js/views/memory.js";
import { renderCpu } from "../dist/js/views/cpu.js";

function setupCtx(role = "admin") {
  const api = new ApiClient();
  api.setCsrfToken("csrf");
  const state = createInitialState();
  state.auth = { authenticated: true, role, auth_mode: "token", tls_enabled: false };
  const cleanups = [];
  const nav = [];
  const opened = [];
  const toasts = [];
  let rerenders = 0;
  let refreshes = 0;
  const ctx = {
    state,
    api,
    isAdmin: () => state.auth?.role === "admin",
    navigate: (v, t) => nav.push([v, t]),
    rerender: () => { rerenders += 1; },
    refreshView: async () => { refreshes += 1; },
    setTimeRange: async () => {},
    updatePrefs: (p) => { state.prefs = { ...state.prefs, ...p }; },
    openProcess: (pid) => opened.push(pid),
    toast: (o) => toasts.push(o),
    registerCleanup: (d) => cleanups.push(typeof d === "function" ? d : () => d.destroy()),
    signOut: async () => {},
    runExport: async () => {},
    getEdition: () => "rust",
    ...createMaskers(state),
  };
  return { ctx, state, nav, opened, toasts, getRerenders: () => rerenders, getRefreshes: () => refreshes, dispose: () => cleanups.forEach((f) => f()) };
}

describe("views: overview, ssd, antigravity, memory, cpu", () => {
  let env;
  beforeEach(() => {
    env = installHarness({ fetchHandler: makeDefaultRouter() });
  });
  afterEach(() => {
    env.restore();
  });

  it("renders Overview loading, adverse, healthy, and critical branches", () => {
    const h = setupCtx();
    const box = el("div");
    renderOverview(box, h.ctx);
    assert.ok(box.textContent.includes("Loading live snapshot"));

    // Adverse snapshot with NVMe critical warning + plural/singular alerts + history
    box.replaceChildren();
    const snap = makeSnapshot();
    snap.ssd.smart.critical_warning = 0x03;
    snap.health.factors = [
      { id: "a", label: "Small", category: "ssd", penalty: 4, severity: "info", detail: "d" },
      { id: "b", label: "Biggest", category: "ssd", penalty: 20, severity: "critical", detail: "d" },
      { id: "c", label: "Mid", category: "memory", penalty: 10, severity: "warning", detail: "d" },
      { id: "d", label: "Fourth", category: "cpu", penalty: 6, severity: "warning", detail: "d" },
    ];
    snap.alerts_summary.critical_open = 2;
    snap.alerts_summary.warning_open = 2;
    h.state.snapshot = snap;
    h.state.history = makeHistory("24h", "1m");
    h.state.auditVerify = { valid: true, checked_entries: 5, head_hash: "a".repeat(64), broken_seq: null, reason: null };
    pushSnapshotRings(h.state.rings, snap);
    renderOverview(box, h.ctx);
    assert.ok(box.textContent.includes("2 critical open alerts"));
    assert.ok(box.textContent.includes("2 warning alerts open"));
    assert.ok(box.textContent.includes("NVMe critical warning"));
    assert.ok(box.textContent.includes("Biggest -20"));
    assert.ok(box.textContent.includes("+1 more"));
    assert.ok(box.textContent.includes("122.9 TB written"));
    assert.ok(box.textContent.includes("Normal"));
    // launchd (!io_available) renders "—" in top writers with neutral meter
    const launchdRow = box.querySelectorAll(".rank-row").find((r) => r.textContent.includes("launchd"));
    assert.ok(launchdRow.textContent.includes("—"));
    assert.equal(launchdRow.querySelector(".meter").getAttribute("data-tone"), "neutral");
    findByTextContains(box, "Inspect task logs").click();
    findByTextContains(box, "All alerts").click();
    findByText(box, "All processes", "button").click();
    findByText(box, "Memory view", "button").click();
    box.querySelector(".rank-row").click();
    box.querySelector(".check-row").click();
    // Click health card to open breakdown modal
    box.querySelector(".card-interactive").click();
    assert.ok(env.doc.querySelector(".modal-dialog"));
    env.doc.querySelector(".modal-backdrop").click();
    // Click all 4 KPI cards
    for (const k of box.querySelectorAll(".kpi-card")) k.click();
    assert.ok(h.nav.length >= 8);
    assert.equal(h.opened[0], 4201);

    // Clean snapshot (no banner, empty writers, no history, memory-only budget, no scan, no volumes, broken audit)
    box.replaceChildren();
    const clean = makeSnapshot({
      health: { score: 100, grade: "healthy", factors: [] },
      top_writers: [],
      top_memory: [],
      volumes: [],
    });
    clean.ssd.available = false;
    clean.ssd.smart.critical_warning = 0x0f; // must be ignored when !ssd.available
    clean.ssd.smart.percentage_used = null;
    clean.ssd.endurance.tbw_written = null;
    clean.ssd.io.write_bps = 100;
    clean.memory.pressure_level = 4;
    clean.agy_summary = {
      ...clean.agy_summary,
      last_scan_ms: null,
      vulnerable_live_daemon_count: 0,
      vulnerable_install_count: 0,
      stale_daemon_count: 0,
      oversized_log_count: 0,
      critical_log_count: 0,
      truncation_events: 0,
      sqlite_32k_count: 0,
      max_wal_ratio: 1,
    };
    clean.self_budget.memory_only = true;
    clean.alerts_summary = { open_count: 0, ack_count: 0, muted_count: 0, resolved_count: 0, critical_open: 0, warning_open: 0, top_open: [] };
    h.state.snapshot = clean;
    h.state.history = null;
    h.state.auditVerify = { valid: false, checked_entries: 2, head_hash: "0", broken_seq: 2, reason: "tampered" };
    renderOverview(box, h.ctx);
    assert.equal(box.querySelector(".adverse-banner"), null);
    assert.ok(box.textContent.includes("Memory only"));
    assert.ok(box.textContent.includes("Broken"));
    // Antigravity KPI card shows Pending when last_scan_ms is null (not "0 live" / "0 vuln")
    const agyKpi = box.querySelectorAll(".kpi-card").find((k) => k.textContent.includes("Antigravity footprint"));
    assert.ok(agyKpi.textContent.includes("Pending"));
    assert.equal(agyKpi.textContent.includes("0 live"), false);
    assert.equal(agyKpi.textContent.includes("0 vuln"), false);

    // Privacy mask hides banner topTitle and primary volume mount_point
    box.replaceChildren();
    const maskedSnap = makeSnapshot();
    maskedSnap.alerts_summary.top_open[0].title = "Burst on WORKSTATION-01 /Users/example/log";
    maskedSnap.volumes[0].mount_point = "/Users/example/data";
    h.state.snapshot = maskedSnap;
    h.state.prefs.privacyMask = true;
    renderOverview(box, h.ctx);
    assert.ok(box.textContent.includes("Burst on host-hidden ~/log"));
    assert.ok(box.textContent.includes("free on ~/data"));
    h.state.prefs.privacyMask = false;

    // Warning-only banner + throttled budget + high WAL + 1h/1d tiers
    box.replaceChildren();
    const warn = makeSnapshot();
    warn.ssd.io.write_bps = 250 * 1024 * 1024;
    warn.memory.pressure_level = 2;
    warn.agy_summary.vulnerable_live_daemon_count = 0;
    warn.agy_summary.critical_log_count = 0;
    warn.agy_summary.truncation_events = 0;
    warn.agy_summary.max_wal_ratio = 60;
    warn.agy_summary.vulnerable_install_count = 0;
    warn.self_budget.throttled = true;
    warn.alerts_summary.critical_open = 0;
    warn.alerts_summary.warning_open = 1;
    warn.alerts_summary.top_open = [];
    h.state.snapshot = warn;
    h.state.history = makeHistory("all", "1d");
    h.state.auditVerify = null;
    renderOverview(box, h.ctx);
    assert.ok(box.textContent.includes("1 warning alert open"));
    assert.ok(box.textContent.includes("Throttled"));

    // Also hit 1h tier and available-good SSD
    box.replaceChildren();
    warn.ssd.io.write_bps = 100;
    warn.ssd.smart.percentage_used = 5;
    warn.alerts_summary.critical_open = 1;
    h.state.history = makeHistory("30d", "1h");
    renderOverview(box, h.ctx);
    assert.ok(box.textContent.includes("1 critical open alert"));
    h.dispose();
  });

  it("renders SSD & Endurance, saves TBW, drags forecaster slider, and handles unavailable SMART", async () => {
    const h = setupCtx();
    const box = el("div");
    renderSsd(box, h.ctx);
    assert.ok(box.textContent.includes("Loading NVMe"));

    box.replaceChildren();
    const detail = makeSsdDetail();
    detail.ssd.smart.critical_warning = 0x05;
    detail.ssd.smart.warning_flags = ["extra_flag"];
    detail.ssd.smart.media_errors = 2;
    detail.ssd.io.read_errors = 1;
    h.state.ssdDetail = detail;
    h.state.prefs.privacyMask = true;
    renderSsd(box, h.ctx);
    assert.ok(box.textContent.includes("••••••••"));
    assert.ok(box.textContent.includes("extra_flag"));
    assert.ok(box.textContent.includes("IOKit NVMe SMART"));
    assert.ok(box.textContent.includes("Per power-on day"));

    // Slider update
    const slider = box.querySelector('input[type="range"]');
    slider.value = "250";
    slider.dispatchEvent(new FakeEvent("input"));
    assert.equal(h.state.whatIfGbPerDay, 250);
    assert.ok(box.textContent.includes("250 GB/day"));

    // Preset chip save + custom invalid + custom save error
    findByText(box, "1200 TBW", "button").click();
    await flush();
    assert.equal(h.getRefreshes(), 1);

    const custom = box.querySelector('input[type="number"]');
    custom.value = "2";
    findByText(box, "Save", "button").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Invalid TBW"));

    env.setFetch(async () => jsonResponse({ error_code: "e", message: "fail" }, 500));
    custom.value = "900";
    findByText(box, "Save", "button").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Could not save TBW"));

    // Copy RAM-disk commands
    const copyBtns = box.querySelectorAll(".code-copy");
    copyBtns[0].click();
    copyBtns[1].click();
    await flush();

    // Unavailable SMART & empty volumes/categories & viewer role
    box.replaceChildren();
    const hv = setupCtx("viewer");
    const d2 = makeSsdDetail();
    d2.ssd.available = false;
    d2.ssd.trim_supported = null;
    d2.ssd.nand_info = { vendor: null, cell_type: null, bits_per_cell: 3, page_size_bytes: null, chip_id: null, encryption: null };
    d2.ssd.smart.available_spare_pct = 50;
    d2.ssd.smart.spare_threshold_pct = 80;
    d2.ssd.smart.percentage_used = null;
    d2.ssd.smart.controller_busy_min = null;
    d2.ssd.endurance = {
      ...d2.ssd.endurance,
      controller_used_pct: null,
      tbw_written: null,
      tbw_used_pct: 85,
      lifetime_gb_per_day: null,
      boot_gb_per_day: null,
      rolling_gb_per_day: null,
      lifetime_gb_per_poh: null,
      dwpd_lifetime: null,
      dwpd_boot: null,
    };
    d2.volumes = [];
    d2.by_category = [];
    d2.nominal_tbw_presets = [];
    d2.smart_history = [{ captured_at_ms: 1_765_800_000_000, bytes_written_total: null }];
    d2.ramdisk_advice.recommended = false;
    d2.ramdisk_advice.create_command = "";
    d2.ramdisk_advice.unmount_command = "";
    hv.state.ssdDetail = d2;
    renderSsd(box, hv.ctx);
    assert.ok(box.textContent.includes("NVMe SMART telemetry unavailable"));
    assert.ok(box.textContent.includes("Not advised now"));
    assert.equal(findByText(box, "Save", "button").disabled, true);
    // Forecaster must NOT fabricate a curve when SMART is unavailable
    assert.ok(box.textContent.includes("No SMART write total available"));
    assert.ok(box.textContent.includes("Projected remaining: —"));
    const disabledSlider = box.querySelector('input[type="range"]');
    assert.equal(disabledSlider.disabled, true);
    disabledSlider.value = "500";
    disabledSlider.dispatchEvent(new FakeEvent("input"));
    assert.equal(hv.state.whatIfGbPerDay, null);
    assert.equal(box.querySelector(".chart-box.is-static canvas"), null);

    // Neutral tbwTone uses neutral swatch (not accent); available SSD with null tbw_written uses bytes_written_total
    box.replaceChildren();
    const d3 = makeSsdDetail();
    d3.ssd.endurance.tbw_written = null;
    d3.ssd.endurance.tbw_used_pct = null;
    hv.state.ssdDetail = d3;
    renderSsd(box, hv.ctx);
    const tbwLegend = box.querySelectorAll(".legend-item").find((n) => n.textContent.includes("Nominal TBW:"));
    assert.equal(tbwLegend.querySelector(".legend-swatch").style.getPropertyValue("background-color"), "#94a3b8");
    assert.equal(box.querySelector('input[type="range"]').disabled, false);
    h.dispose();
    hv.dispose();
  });

  it("renders all 5 Antigravity sub-tabs and actions", async () => {
    const h = setupCtx();
    const box = el("div");
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("Loading forensic scan"));

    // Run scan & deep scan & scan error
    findByTextContains(box, "Run scan").click();
    await flush();
    assert.ok(h.state.antigravity !== null);
    findByText(box, "Deep size scan", "button").click();
    await flush();
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "busy" }, 500));
    findByTextContains(box, "Run scan").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Scan failed"));
    env.setFetch(makeDefaultRouter());

    // Tab 1: versions & daemons (also verify javascript: link stripped and No fix listed)
    h.state.antigravity.versions.push({
      component: "vscode_ext",
      display_name: "VS Code Ext",
      installed: true,
      version: "1.13.0",
      path: "/Users/example/ext",
      fixed_version: null,
      status: "vulnerable",
      installed_at_ms: null,
      binary_mtime_ms: null,
      binary_inode: null,
      advisory_ids: ["AGY-ADV-2026-001"],
    });
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("No fix listed"));
    assert.equal(box.querySelectorAll("a").length, 1);
    assert.equal(box.querySelector("a").getAttribute("rel"), "noopener noreferrer");
    // Click vulnerable row, click Update button (stopPropagation), and keyboard Enter/Space on row
    const verRows = box.querySelectorAll("tbody tr");
    assert.ok(verRows[0].className.includes("is-clickable"));
    const updateBtns = Array.from(box.querySelectorAll("button")).filter((b) => b.textContent === "Update");
    assert.ok(updateBtns.length >= 1);
    updateBtns[0].click();
    await flush();
    assert.ok(env.doc.body.textContent.includes("Update "));
    env.doc.querySelector(".modal-backdrop")?.click();
    verRows[0].click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();
    verRows[0].dispatchEvent(new FakeEvent("keydown", { key: "Enter" }));
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();
    verRows[0].dispatchEvent(new FakeEvent("keydown", { key: " " }));
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();
    findByText(box, "Inspect", "button").click();
    assert.equal(h.opened[0], 4203);
    findByText(box, "Preflight cycle", "button").click();
    await flush();
    assert.equal(h.nav[0][0], "guardrails");
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "pf fail" }, 500));
    findByText(box, "Preflight cycle", "button").click();
    await flush();
    env.setFetch(makeDefaultRouter());
    findByText(box, "Clean stale", "button").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();
    findByTextContains(box, "Clean 1 dead").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();

    // Switch tab button
    findByText(box, "Task logs & probe", "button").click();
    assert.equal(h.state.agyTab, "logs");

    // Tab 2: logs
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    const cb = box.querySelector('input[type="checkbox"]');
    cb.checked = true;
    cb.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.selectedLogPaths.size, 1);
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    findByTextContains(box, "Quarantine selected (1)").click();
    await flush();
    findByTextContains(env.doc.querySelector(".modal-foot"), "Quarantine files").click();
    await flush();
    assert.equal(h.state.selectedLogPaths.size, 0);

    findByText(box, "Probe", "button").click();
    env.doc.querySelector(".modal-backdrop")?.click();
    findByTextContains(box, "Run burst probe").click();
    env.doc.querySelector(".modal-backdrop")?.click();
    findByText(box, "Quarantine", "button").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();

    findByText(box, "Hot", "button").click();
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("task-2.log"));
    findByText(box, "Ok", "button").click();
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("No matching task logs"));
    // Uncheck branch
    h.state.logSeverityFilter = "all";
    h.state.selectedLogPaths.add(h.state.antigravity.task_logs.items[0].path);
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    const cb2 = box.querySelector('input[type="checkbox"]');
    cb2.checked = false;
    cb2.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.selectedLogPaths.size, 0);

    // Tab 3: sqlite (sort toggle, quota unconfigured & unavailable)
    h.state.agyTab = "sqlite";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("Idle quota drop detected"));
    findByTextContains(box, "WAL ↓", "th").click();
    assert.equal(h.state.sqliteSort.order, "asc");
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    findByText(box, "DB size", "th").click();
    assert.equal(h.state.sqliteSort.key, "db_bytes");

    h.state.antigravity.quota_watch = { configured: false, available: false, source_path: null, last_updated_ms: null, idle_drop_detected: false, note: null, buckets: [] };
    h.state.antigravity.idle_churn.detected = false;
    h.state.antigravity.idle_churn.note = null;
    h.state.antigravity.sqlite_audit.page_size_counts = {};
    h.state.antigravity.sqlite_audit.items = [];
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("Not configured"));

    h.state.antigravity.quota_watch = { configured: true, available: false, source_path: "/x", last_updated_ms: null, idle_drop_detected: false, note: null, buckets: [] };
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("Cache unavailable"));

    // Tab 4: profiles & duplicates & crash logs
    h.state.antigravity = makeAntigravityReport();
    h.state.agyTab = "profiles";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("conv-dup-1"));
    findByTextContains(box, "Quarantine 1 inactive").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();
    findByText(box, "Quarantine", "button").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();

    // Empty versions/advisories-object/profiles/duplicates/crashes
    const emptyRep = makeAntigravityReport();
    emptyRep.versions = [];
    emptyRep.daemons = [];
    emptyRep.advisories = { advisories: [] };
    emptyRep.profiles = [];
    emptyRep.duplicates = { duplicate_conversation_count: 0, duplicate_bytes_est: 0, items: [] };
    emptyRep.crash_logs = [];
    h.state.antigravity = emptyRep;
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("No crash logs found"));
    h.state.agyTab = "versions";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("No advisories loaded"));

    // Tab 5: workspace audit (empty path, success, error, clean result, apply button)
    h.state.agyTab = "workspace";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    findByTextContains(box, "Audit workspace").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Path required"));

    const inp = box.querySelector("input");
    inp.value = "/Users/example/src/repo";
    inp.dispatchEvent(new FakeEvent("input"));
    findByTextContains(box, "Audit workspace").click();
    await flush();
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("bundle.min.js"));
    findByTextContains(box, "Dry-run / Apply .antigravityignore").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();

    // Clean workspace result with string vscode settings
    h.state.workspaceAudit = {
      ...h.state.workspaceAudit,
      has_vscode_watcher_exclude: true,
      missing_patterns: [],
      unignored_dirs: [],
      large_single_line_files: [],
      recommended_ignore_text: "",
      recommended_vscode_settings: "{}",
      capped: false,
    };
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("All recommended ignore patterns"));

    env.setFetch(async () => jsonResponse({ error_code: "e", message: "denied" }, 403));
    findByTextContains(box, "Audit workspace").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Workspace audit failed"));

    // Privacy mask locks workspacePath input (readOnly, masked) while keeping real path on audit
    env.setFetch(makeDefaultRouter());
    h.state.prefs.privacyMask = true;
    h.state.snapshot = makeSnapshot();
    h.state.workspacePath = "/Users/example/src/repo";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    const maskedWsInp = box.querySelector('input[aria-label="Workspace directory path"]');
    assert.equal(maskedWsInp.readOnly, true);
    assert.equal(maskedWsInp.value, "~/src/repo");
    assert.ok(box.textContent.includes("Turn off Privacy Mask to edit paths"));
    maskedWsInp.value = "~/tampered";
    maskedWsInp.dispatchEvent(new FakeEvent("input"));
    assert.equal(h.state.workspacePath, "/Users/example/src/repo");
    findByTextContains(box, "Audit workspace").click();
    await flush();
    const wsReq = env.requests.filter((r) => r.url === "/api/v1/workspace/audit").pop();
    assert.equal(JSON.parse(wsReq.body).path, "/Users/example/src/repo");

    // Empty masked workspacePath stays "" and profiles/notes are masked
    h.state.workspacePath = "";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.equal(box.querySelector('input[aria-label="Workspace directory path"]').value, "");
    h.state.antigravity = makeAntigravityReport();
    h.state.antigravity.daemons[0].profile = "alex-work";
    h.state.antigravity.idle_churn.note = "Churn in /Users/example/db on WORKSTATION-01";
    h.state.antigravity.quota_watch.note = "Drop on workstation-01";
    h.state.agyTab = "sqlite";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("Churn in ~/db on host-hidden"));
    assert.ok(box.textContent.includes("Drop on host-hidden"));
    h.state.agyTab = "versions";
    box.replaceChildren();
    renderAntigravity(box, h.ctx);
    assert.ok(box.textContent.includes("user-hidden-work"));
    h.dispose();
  });

  it("renders Memory & Swap and CPU & Thermals views including empty/desktop branches", () => {
    const h = setupCtx();
    const box = el("div");
    renderMemory(box, h.ctx);
    assert.ok(box.textContent.includes("Loading memory"));
    box.replaceChildren();
    renderCpu(box, h.ctx);
    assert.ok(box.textContent.includes("Loading CPU"));

    const snap = makeSnapshot();
    h.state.snapshot = snap;
    h.state.history = makeHistory();
    pushSnapshotRings(h.state.rings, snap);

    box.replaceChildren();
    renderMemory(box, h.ctx);
    assert.ok(box.textContent.includes("swapfile0"));
    findByText(box, "Terms guide", "button").click();
    env.doc.querySelector(".modal-backdrop").click();
    box.querySelector("tbody tr").click();
    assert.equal(h.opened[0], 4201);

    // Memory with null encryption, no swapfiles, no leak slopes, zero total
    const s2 = makeSnapshot({ leak_suspects: [], top_memory: [] });
    s2.memory.swap_encrypted = null;
    s2.memory.swapfiles = [];
    s2.memory.total_bytes = 0;
    h.state.snapshot = s2;
    h.state.history = null;
    box.replaceChildren();
    renderMemory(box, h.ctx);
    assert.ok(box.textContent.includes("Encryption unknown"));
    assert.ok(box.textContent.includes("No growth slopes yet"));
    const unkPill = box.querySelectorAll(".pill").find((p) => p.textContent.includes("Encryption unknown"));
    assert.equal(unkPill.getAttribute("data-tone"), "neutral");

    // Unencrypted swap uses warn tone; disclosure open state persists across renders
    s2.memory.swap_encrypted = false;
    box.replaceChildren();
    renderMemory(box, h.ctx);
    const unencPill = box.querySelectorAll(".pill").find((p) => p.textContent.includes("Unencrypted"));
    assert.equal(unencPill.getAttribute("data-tone"), "warn");
    const det = box.querySelector("details.disclosure");
    det.open = true;
    det.dispatchEvent(new FakeEvent("toggle"));
    assert.equal(h.state.openDisclosures.has("memory-terms"), true);
    box.replaceChildren();
    renderMemory(box, h.ctx);
    assert.equal(box.querySelector("details.disclosure").open, true);
    const det2 = box.querySelector("details.disclosure");
    det2.open = false;
    det2.dispatchEvent(new FakeEvent("toggle"));
    assert.equal(h.state.openDisclosures.has("memory-terms"), false);

    // CPU full + desktop (no battery, no cores, thermal warning, net errors, empty suspects)
    h.state.snapshot = snap;
    box.replaceChildren();
    renderCpu(box, h.ctx);
    assert.equal(box.querySelectorAll(".core-tile").length, 4);
    assert.equal(box.querySelector(".core-grid").getAttribute("data-cols"), "4");
    box.querySelector("tbody tr").click();
    assert.equal(h.opened[1], 4202);

    // 12-core layout -> 6 cols (6x2)
    const s12 = makeSnapshot();
    s12.cpu.cores = Array.from({ length: 12 }, (_, i) => ({ core_index: i, cluster: i < 4 ? "E" : "P", total_pct: 15, user_pct: 10, system_pct: 5, idle_pct: 85 }));
    h.state.snapshot = s12;
    box.replaceChildren();
    renderCpu(box, h.ctx);
    assert.equal(box.querySelector(".core-grid").getAttribute("data-cols"), "6");

    const s3 = makeSnapshot({ top_cpu: [] });
    s3.cpu.cores = [];
    s3.battery.present = false;
    s3.thermal.warning_note = "Fans elevated";
    s3.thermal.zones = [];
    s3.thermal.battery_temp_c = null;
    s3.network.rx_errors = 3;
    s3.fds.max_procs = 0;
    h.state.snapshot = s3;
    box.replaceChildren();
    renderCpu(box, h.ctx);
    assert.ok(box.textContent.includes("Not present"));
    assert.ok(box.textContent.includes("Fans elevated"));
    assert.ok(box.textContent.includes("No active CPU suspects"));
    h.dispose();
  });
});
