// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FakeEvent, findByText, findByTextContains, flush, installHarness, jsonResponse } from "./helpers/dom_harness.mjs";
import {
  makeAlert,
  makeAntigravityReport,
  makeDefaultRouter,
  makePoliciesResponse,
  makeProcess,
  makeProcessesResponse,
  makeQuarantineResponse,
  makeSettings,
  makeSnapshot,
  makeStorageResponse,
} from "./helpers/sample_data.mjs";
import { ApiClient } from "../dist/js/api.js";
import { el } from "../dist/js/dom.js";
import { createInitialState, createMaskers } from "../dist/js/state.js";
import { renderProcesses } from "../dist/js/views/processes.js";
import { renderGuardrails } from "../dist/js/views/guardrails.js";
import { renderAlerts } from "../dist/js/views/alerts.js";
import { renderStorage } from "../dist/js/views/storage.js";

function setupCtx(role = "admin") {
  const api = new ApiClient();
  api.setCsrfToken("csrf");
  const state = createInitialState();
  state.auth = { authenticated: true, role, auth_mode: "token", tls_enabled: false, expires_at_ms: 1_765_828_800_000 };
  state.snapshot = makeSnapshot();
  const cleanups = [];
  const toasts = [];
  const opened = [];
  const exports = [];
  let signedOut = 0;
  const ctx = {
    state,
    api,
    isAdmin: () => state.auth?.role === "admin",
    navigate: () => {},
    rerender: () => {},
    refreshView: async () => {},
    setTimeRange: async () => {},
    updatePrefs: (p) => { state.prefs = { ...state.prefs, ...p }; },
    openProcess: (pid) => opened.push(pid),
    toast: (o) => toasts.push(o),
    registerCleanup: (d) => cleanups.push(typeof d === "function" ? d : () => d.destroy()),
    signOut: async () => { signedOut += 1; },
    runExport: async (f, r, c) => { exports.push([f, r, Boolean(c)]); },
    getEdition: () => "rust",
    ...createMaskers(state),
  };
  return { ctx, state, toasts, opened, exports, getSignedOut: () => signedOut, dispose: () => cleanups.forEach((f) => f()) };
}

describe("views: processes, guardrails, alerts, storage", () => {
  let env;
  beforeEach(() => {
    env = installHarness({ fetchHandler: makeDefaultRouter() });
  });
  afterEach(() => {
    env.restore();
  });

  it("renders Processes in flat, grouped, and tree modes with search, sort, and CSV", async () => {
    const h = setupCtx();
    const box = el("div");
    renderProcesses(box, h.ctx);
    assert.ok(box.textContent.includes("Loading process table"));

    const resp = makeProcessesResponse();
    // Add a cycle pair to test tree cycle guard + equal metric tie-breaker
    resp.processes.push(makeProcess({ pid: 500, ppid: 501, name: "cyc-a", phys_written_bytes: 100, open_fds: null }));
    resp.processes.push(makeProcess({ pid: 501, ppid: 500, name: "cyc-b", phys_written_bytes: 100, open_fds: null }));
    h.state.processes = resp;
    box.replaceChildren();
    renderProcesses(box, h.ctx);
    assert.ok(box.textContent.includes("language_server"));

    // Sort toggle and switch column
    findByTextContains(box, "Phys writes ↓", "th").click();
    assert.equal(h.state.processFilters.order, "asc");
    findByText(box, "CPU", "th").click();
    assert.equal(h.state.processFilters.sort, "cpu_pct");

    // Click process row
    box.querySelector("tbody tr").click();
    assert.ok(h.opened.length >= 1);

    // Search filter + Enter + empty
    const search = box.querySelector("#agy-proc-search");
    search.value = "no-such-proc";
    search.dispatchEvent(new FakeEvent("input"));
    assert.ok(box.textContent.includes("No matching processes"));
    search.value = "agy-helper";
    search.dispatchEvent(new FakeEvent("input"));
    search.dispatchEvent(new FakeEvent("keydown", { key: "Enter" }));
    assert.ok(box.textContent.includes("agy-helper"));
    search.value = "";
    search.dispatchEvent(new FakeEvent("input"));

    // Orphans only toggle
    const orphanCb = box.querySelector('input[type="checkbox"]');
    orphanCb.checked = true;
    orphanCb.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.processFilters.orphansOnly, true);
    orphanCb.checked = false;
    orphanCb.dispatchEvent(new FakeEvent("change"));

    // Category chip
    findByText(box, "Antigravity", "button").click();
    assert.equal(h.state.processFilters.category, "antigravity");

    // Grouped mode (filtered -> client aggregate, then unfiltered -> server groups)
    findByText(box, "Grouped by app", "button").click();
    box.replaceChildren();
    renderProcesses(box, h.ctx);
    box.querySelector("tbody tr").click(); // expand
    assert.ok(box.querySelectorAll("tbody tr").length >= 2);
    box.querySelectorAll("tbody tr")[1].click(); // open member
    box.querySelector("tbody tr").click(); // collapse

    h.state.processFilters.category = "";
    h.state.processFilters.sort = "cpu_pct";
    h.state.processFilters.order = "asc";
    box.replaceChildren();
    renderProcesses(box, h.ctx);
    assert.ok(box.textContent.includes("Application group"));
    // Grouped mode honors sort/order (System 1% before Antigravity 100.9% when asc)
    assert.ok(box.querySelectorAll("tbody tr")[0].textContent.includes("System"));
    findByTextContains(box, "CPU ↑", "th").click();
    assert.equal(h.state.processFilters.order, "desc");
    assert.ok(box.querySelectorAll("tbody tr")[0].textContent.includes("Antigravity"));
    findByText(box, "Procs", "th").click();
    assert.equal(h.state.processFilters.sort, "proc_count");
    // Per-process-only sort key falls back to phys_written_bytes + tie-breaker
    h.state.processFilters.sort = "vsz_bytes";
    h.state.processes.groups.push({ app_group: "Alpha", category: "other", proc_count: 1, cpu_pct: 0, footprint_bytes: 0, phys_written_bytes: 0, logical_written_bytes: 0, write_bps: 0 });
    box.replaceChildren();
    renderProcesses(box, h.ctx);

    // Tree mode
    h.state.processFilters.viewMode = "tree";
    box.replaceChildren();
    renderProcesses(box, h.ctx);
    assert.ok(box.textContent.includes("└─"));

    // CSV download & copy (and clipboard fail)
    findByText(box, "CSV", "button").click();
    assert.equal(env.downloads.length, 1);
    findByText(box, "Copy CSV", "button").click();
    await flush();
    assert.ok(env.clipboard.text.includes("language_server"));
    env.clipboard.shouldFail = true;
    findByText(box, "Copy CSV", "button").click();
    await flush();
    h.dispose();
  });

  it("renders Guardrails & Cycling: modes, policies, cycling, and quarantine", async () => {
    const h = setupCtx();
    const box = el("div");
    renderGuardrails(box, h.ctx);
    assert.ok(box.textContent.includes("Loading guardrail"));

    h.state.policies = makePoliciesResponse();
    h.state.policies.policies.push({
      rule_id: "ssd_temp_c",
      label: "NVMe temperature",
      category: "ssd",
      enabled: true,
      warn_threshold: 55,
      crit_threshold: 70,
      unit: "C",
      action_mode: "notify",
      cooldown_sec: 300,
      sustain_sec: 15,
    });
    h.state.quarantine = makeQuarantineResponse();
    h.state.antigravity = makeAntigravityReport();
    box.replaceChildren();
    renderGuardrails(box, h.ctx);

    // Switch to Dry-Run then Protect (via confirmation modal)
    findByText(box, "Dry-Run", "button").click();
    await flush();
    assert.equal(h.state.policies.guard_mode, "dry_run");
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    assert.ok(box.textContent.includes("Dry-Run mode is active"));

    findByText(box, "Protect", "button").click();
    findByText(env.doc.querySelector(".modal-foot"), "Enable Protect mode", "button").click();
    await flush();
    assert.equal(h.state.policies.guard_mode, "protect");
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    assert.ok(box.textContent.includes("Protect mode is active"));

    // Meeting guard toggle
    const switches = box.querySelectorAll('input[type="checkbox"]');
    switches[0].checked = true;
    switches[0].dispatchEvent(new FakeEvent("change"));
    await flush();
    assert.equal(h.state.policies.meeting_guard, true);

    // Edit policy rule, revert to clean, edit again, discard, edit and save
    const warnInp = box.querySelector('input[aria-label="SSD write rate warning threshold"]');
    warnInp.value = "60";
    warnInp.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.policyDrafts.size, 1);
    warnInp.value = "50";
    warnInp.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.policyDrafts.size, 0);

    const sel = box.querySelector('select[aria-label="SSD write rate action"]');
    sel.value = "pause";
    sel.dispatchEvent(new FakeEvent("change"));
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    assert.ok(box.textContent.includes("1 unsaved"));
    findByText(box, "Discard", "button").click();
    assert.equal(h.state.policyDrafts.size, 0);

    const enCb = box.querySelector('input[aria-label="Enable SSD write rate"]');
    enCb.checked = false;
    enCb.dispatchEvent(new FakeEvent("change"));
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    findByText(box, "Save policies", "button").click();
    await flush();
    assert.equal(h.state.policyDrafts.size, 0);

    // Cycling: toggle candidate chip, add custom PID, run preflight, dry-run, execute
    const chip = findByTextContains(box, "#4201");
    chip.click();
    assert.equal(h.state.selectedCyclePids.has(4201), true);
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    findByTextContains(box, "#4201").click();
    assert.equal(h.state.selectedCyclePids.has(4201), false);

    const pidInp = box.querySelector('input[aria-label="Add PID to cycle"]');
    pidInp.value = "4201";
    findByText(box, "Add PID", "button").click();
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    findByTextContains(box, "Run preflight (1)").click();
    await flush();
    assert.ok(h.state.cyclePreflight !== null);

    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    const forceCb = box.querySelector('input[aria-label="Allow cycling busy processes"]');
    forceCb.checked = true;
    forceCb.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.cycleForceIfBusy, true);
    // Persists across rerender
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    assert.equal(box.querySelector('input[aria-label="Allow cycling busy processes"]').checked, true);

    // Changing selectedCyclePids clears stale cyclePreflight (both chip and Add PID)
    findByTextContains(box, "#4203").click();
    assert.equal(h.state.cyclePreflight, null);
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    findByTextContains(box, "Run preflight").click();
    await flush();
    assert.ok(h.state.cyclePreflight !== null);
    const pidInp2 = box.querySelector('input[aria-label="Add PID to cycle"]');
    pidInp2.value = "4204";
    findByText(box, "Add PID", "button").click();
    assert.equal(h.state.cyclePreflight, null);
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    findByTextContains(box, "Run preflight").click();
    await flush();

    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    findByText(box, "Dry-run cycle", "button").click();
    await flush();
    findByText(box, "Cycle gracefully", "button").click();
    findByText(env.doc.querySelector(".modal-foot"), "Cycle gracefully", "button").click();
    await flush();
    assert.equal(h.state.cyclePreflight, null);
    assert.equal(h.state.cycleForceIfBusy, false);

    // Restore button on quarantined item
    findByText(box, "Restore", "button").click();
    await flush();
    env.doc.querySelector(".modal-backdrop")?.click();

    // Error branches & empty candidates/quarantine
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "err" }, 500));
    h.state.snapshot = null;
    h.state.antigravity = null;
    h.state.quarantine = { items: [] };
    h.state.selectedCyclePids.add(4201);
    h.state.policyDrafts.set("ssd_write_rate_mibs", { ...h.state.policies.policies[0], enabled: true, warn_threshold: 99 });
    box.replaceChildren();
    renderGuardrails(box, h.ctx);
    assert.ok(box.textContent.includes("Quarantine is empty"));
    findByText(box, "Observe", "button").click();
    box.querySelectorAll('input[type="checkbox"]')[0].dispatchEvent(new FakeEvent("change"));
    findByText(box, "Save policies", "button").click();
    findByTextContains(box, "Run preflight").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Preflight failed"));
    h.dispose();
  });

  it("renders Alerts & Audit, transitions, chain verify, and exports", async () => {
    const h = setupCtx();
    const box = el("div");
    renderAlerts(box, h.ctx);
    assert.ok(box.textContent.includes("Loading alerts"));

    h.state.alerts = {
      alerts: [
        makeAlert(),
        makeAlert({ alert_id: "alrt-2", state: "resolved", severity: "warning", remediation_hint: "" }),
      ],
      counts: { open_count: 1, ack_count: 0, muted_count: 0, resolved_count: 1, critical_open: 1, warning_open: 0 },
    };
    h.state.audit = {
      total_entries: 1,
      entries: [{ seq: 1, created_at_ms: 1_765_800_000_000, actor: "admin", action: "x", target: "/Users/example/t", outcome: "ok", detail_json: "{}", prev_hash: "0".repeat(64), entry_hash: "f".repeat(64) }],
    };
    h.state.alertFilters.category = "custom_cat";
    h.state.lastExportSha = { format: "markdown", sha256: "e".repeat(64), filename: "report.md" };
    box.replaceChildren();
    renderAlerts(box, h.ctx);

    // Filter selects
    for (const [aria, val] of [["Filter by state", "open"], ["Filter by severity", "critical"], ["Filter by category", "ssd_wear"]]) {
      const s = box.querySelector(`select[aria-label="${aria}"]`);
      s.value = val;
      s.dispatchEvent(new FakeEvent("change"));
    }

    // Alert transitions
    for (const lbl of ["Acknowledge", "Mute 1h", "Mute 24h", "Resolve", "Reopen"]) {
      findByText(box, lbl, "button").click();
    }
    await flush();

    // Verify SHA-256 chain (valid + broken + error)
    findByTextContains(box, "Verify SHA-256 chain").click();
    await flush();
    box.replaceChildren();
    renderAlerts(box, h.ctx);
    assert.ok(box.textContent.includes("Chain verified intact"));

    env.setFetch(async () => jsonResponse({ valid: false, checked_entries: 2, head_hash: "0", broken_seq: 2, reason: "Mismatch" }));
    findByTextContains(box, "Verify SHA-256 chain").click();
    await flush();
    box.replaceChildren();
    renderAlerts(box, h.ctx);
    assert.ok(box.textContent.includes("Chain broken at seq #2"));

    env.setFetch(async () => jsonResponse({ error_code: "e", message: "boom" }, 500));
    findByTextContains(box, "Verify SHA-256 chain").click();
    findByText(box, "Acknowledge", "button").click();
    await flush();

    // Export buttons + redact toggle + audit CSV
    const redactCb = box.querySelector('input[type="checkbox"]');
    redactCb.checked = false;
    redactCb.dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.exportRedact, false);
    findByText(box, "Markdown", "button").click();
    findByText(box, "JSON", "button").click();
    const csvBtns = box.querySelectorAll("button").filter((b) => b.textContent.trim() === "CSV");
    csvBtns[0].click(); // export CSV
    csvBtns[1].click(); // audit CSV
    findByText(box, "Copy Markdown summary", "button").click();
    assert.equal(h.exports.length, 4);
    assert.equal(env.downloads.length, 1);

    // Privacy mask masks alert title, summary, remediation_hint, av.reason, and actor
    h.state.prefs.privacyMask = true;
    h.state.alerts = {
      alerts: [
        makeAlert({
          title: "Spike on WORKSTATION-01",
          summary: "By alex in /Users/example/tmp",
          remediation_hint: "Check /Users/example/logs on workstation-01",
        }),
      ],
      counts: { open_count: 1, ack_count: 0, muted_count: 0, resolved_count: 0, critical_open: 1, warning_open: 0 },
    };
    h.state.audit = {
      total_entries: 1,
      entries: [{ seq: 1, created_at_ms: 1_765_800_000_000, actor: "alex@WORKSTATION-01", action: "x", target: "/Users/example/t", outcome: "ok", detail_json: "{}", prev_hash: "0".repeat(64), entry_hash: "f".repeat(64) }],
    };
    h.state.auditVerify = { valid: false, checked_entries: 1, head_hash: "0", broken_seq: 1, reason: "Bad row in /Users/example/guard.db" };
    box.replaceChildren();
    renderAlerts(box, h.ctx);
    assert.ok(box.textContent.includes("Spike on host-hidden"));
    assert.ok(box.textContent.includes("Check ~/logs on host-hidden"));
    assert.ok(box.textContent.includes("Bad row in ~/guard.db"));
    assert.ok(box.textContent.includes("user-hidden@host-hidden"));
    assert.equal(box.textContent.includes("/Users/example"), false);
    h.state.prefs.privacyMask = false;

    // Empty alerts & audit
    h.state.alerts = { alerts: [], counts: { open_count: 0, ack_count: 0, muted_count: 0, resolved_count: 0, critical_open: 0, warning_open: 0 } };
    h.state.audit = { total_entries: 0, entries: [] };
    box.replaceChildren();
    renderAlerts(box, h.ctx);
    assert.ok(box.textContent.includes("No alerts match"));
    assert.ok(box.textContent.includes("No audit entries"));
    h.dispose();
  });

  it("renders Storage & Settings: tiers, actions, benchmark, settings form, prefs, and session", async () => {
    const h = setupCtx();
    const box = el("div");
    renderStorage(box, h.ctx);
    assert.ok(box.textContent.includes("Loading persistence stats"));

    h.state.storage = makeStorageResponse();
    h.state.settings = makeSettings();
    box.replaceChildren();
    renderStorage(box, h.ctx);
    assert.ok(box.textContent.includes("No benchmark run yet"));
    assert.ok(box.textContent.includes("365-day retention"));
    assert.ok(box.textContent.includes("3,650-day retention"));
    assert.ok(box.textContent.includes("4,194,304 B (4 MiB)"));
    assert.equal(box.querySelector('input[aria-label="Sample interval (sec)"]').getAttribute("max"), "60");
    assert.equal(box.querySelector('input[aria-label="Flush interval (sec)"]').getAttribute("max"), "86400");

    // Maintenance actions including benchmark
    findByText(box, "Flush now", "button").click();
    findByText(box, "Compact", "button").click();
    findByText(box, "Integrity check", "button").click();
    findByTextContains(box, "Run write-amp benchmark").click();
    await flush();
    assert.ok(h.state.lastBenchmark !== null);

    box.replaceChildren();
    renderStorage(box, h.ctx);
    assert.ok(box.textContent.includes("Coalesced 4 KiB STRICT"));

    // Save settings form (success + error)
    const form = box.querySelector("form");
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Settings saved"));

    env.setFetch(async () => jsonResponse({ error_code: "e", message: "bad" }, 400));
    form.dispatchEvent(new FakeEvent("submit"));
    findByText(box, "Flush now", "button").click();
    await flush();
    assert.ok(h.toasts.some((t) => t.title === "Could not save settings"));

    // UI prefs: theme, density, privacy mask, notifications (denied & granted), chime, test chime, sign out
    findByText(box, "Alabaster", "button").click();
    assert.equal(h.state.prefs.theme, "alabaster");
    findByText(box.querySelector('[aria-label="Layout density"]'), "Compact", "button").click();
    assert.equal(h.state.prefs.density, "compact");

    const cbs = box.querySelectorAll('input[type="checkbox"]');
    cbs[0].checked = true;
    cbs[0].dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.prefs.privacyMask, true);

    env.FakeNotification.permission = "denied";
    cbs[1].checked = true;
    cbs[1].dispatchEvent(new FakeEvent("change"));
    await flush();
    assert.equal(h.state.prefs.notifications, false);

    env.FakeNotification.permission = "granted";
    cbs[1].checked = true;
    cbs[1].dispatchEvent(new FakeEvent("change"));
    await flush();
    assert.equal(h.state.prefs.notifications, true);

    cbs[2].checked = true;
    cbs[2].dispatchEvent(new FakeEvent("change"));
    assert.equal(h.state.prefs.alertChime, true);

    findByText(box, "Test chime", "button").click();
    assert.equal(env.audioCalls.length, 1);
    findByText(box, "Sign out", "button").click();
    await flush();
    assert.equal(h.getSignedOut(), 1);

    // Privacy mask locks path inputs, masks curl origin & lastStorageMsg, and preserves real paths on save
    env.setFetch(makeDefaultRouter());
    h.state.prefs.privacyMask = true;
    h.state.settings = { ...makeSettings(), quota_cache_path: "/Users/example/quota.json" };
    h.state.lastStorageMsg = "Flushed /Users/example/guard.db on WORKSTATION-01";
    box.replaceChildren();
    renderStorage(box, h.ctx);
    const qInp = box.querySelector('input[aria-label="Quota cache path"]');
    const gArea = box.querySelector('textarea[aria-label="Gemini roots"]');
    const wArea = box.querySelector('textarea[aria-label="Workspace roots"]');
    assert.equal(qInp.readOnly, true);
    assert.equal(gArea.readOnly, true);
    assert.equal(wArea.readOnly, true);
    assert.equal(qInp.value, "~/quota.json");
    assert.equal(gArea.value, "~/.gemini");
    assert.equal(wArea.value, "~/src");
    assert.ok(box.textContent.includes("Turn off Privacy Mask to edit paths"));
    assert.ok(box.textContent.includes("Flushed ~/guard.db on host-hidden"));
    assert.ok(box.textContent.includes("http://host-hidden:8765/metrics"));
    box.querySelector("form").dispatchEvent(new FakeEvent("submit"));
    await flush();
    const saveReq = env.requests.filter((r) => r.url === "/api/v1/settings" && r.method === "POST").pop();
    const saved = JSON.parse(saveReq.body);
    assert.equal(saved.quota_cache_path, "/Users/example/quota.json");
    assert.deepEqual(saved.gemini_roots, ["/Users/example/.gemini"]);
    assert.deepEqual(saved.workspace_roots, ["/Users/example/src"]);

    // Memory-only & throttled & viewer
    const hv = setupCtx("viewer");
    hv.state.storage = makeStorageResponse();
    hv.state.storage.pragmas = {
      ...hv.state.storage.pragmas,
      synchronous: 1,
      temp_store: 2,
      auto_vacuum: 2,
      wal_autocheckpoint: 256,
      page_size: 4096,
    };
    hv.state.storage.memory_only = true;
    hv.state.storage.self_budget.memory_only = true;
    hv.state.settings = { ...makeSettings(), quarantine_dir: undefined };
    hv.state.auth.tls_enabled = true;
    box.replaceChildren();
    renderStorage(box, hv.ctx);
    assert.ok(box.textContent.includes("Memory-only"));
    assert.ok(box.textContent.includes("1 (NORMAL)"));
    assert.ok(box.textContent.includes("2 (MEMORY)"));
    assert.ok(box.textContent.includes("2 (INCREMENTAL)"));
    assert.ok(box.textContent.includes("4,096 B (4 KiB)"));
    assert.ok(box.textContent.includes("256 pages (1 MiB)"));
    box.querySelector("form").dispatchEvent(new FakeEvent("submit"));
    hv.state.storage.pragmas.page_size = "unknown";
    hv.state.storage.pragmas.wal_autocheckpoint = "128";
    hv.state.storage.self_budget.memory_only = false;
    hv.state.storage.self_budget.throttled = true;
    box.replaceChildren();
    renderStorage(box, hv.ctx);
    assert.ok(box.textContent.includes("Throttled"));
    assert.ok(box.textContent.includes("128 pages"));
    hv.state.storage.pragmas.wal_autocheckpoint = "off";
    hv.state.storage.pragmas.journal_size_limit = -1;
    hv.state.settings = null;
    box.replaceChildren();
    renderStorage(box, hv.ctx);
    assert.ok(box.textContent.includes("-1 (unlimited)"));
    assert.ok(box.textContent.includes("Retention from settings"));
    hv.state.storage.pragmas.journal_size_limit = 0;
    box.replaceChildren();
    renderStorage(box, hv.ctx);
    assert.ok(box.textContent.includes("0 (truncate)"));
    hv.state.storage.pragmas.journal_size_limit = "custom";
    box.replaceChildren();
    renderStorage(box, hv.ctx);
    h.dispose();
    hv.dispose();
  });
});
