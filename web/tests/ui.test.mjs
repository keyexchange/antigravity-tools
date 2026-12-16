// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FakeEvent, findByText, findByTextContains, flush, installHarness, jsonResponse } from "./helpers/dom_harness.mjs";
import { makeDefaultRouter, makeQuarantineResponse, makeSnapshot } from "./helpers/sample_data.mjs";
import { ApiClient, ApiError } from "../dist/js/api.js";
import { renderAuthView } from "../dist/js/auth_view.js";
import { el } from "../dist/js/dom.js";
import {
  openComponentUpdateModal,
  openExclusionPreviewModal,
  openHealthBreakdownModal,
  openMemoryGuideModal,
  openProbeLogModal,
  openProtectModeModal,
  openRemediationModal,
  openRestoreModal,
} from "../dist/js/modals.js";
import { openProcessDrawer } from "../dist/js/process_drawer.js";
import { createInitialState, createMaskers } from "../dist/js/state.js";
import {
  ADMIN_REQUIRED_HINT,
  ToastManager,
  adminButton,
  card,
  closeAllOverlays,
  codeBlock,
  emptyState,
  formatError,
  hasBlockingModal,
  hasOpenOverlay,
  kpiCard,
  kvGrid,
  loadingState,
  meter,
  metricSpan,
  notice,
  openCommandPalette,
  openConfirmModal,
  openDrawer,
  openModal,
  openShortcutsModal,
  pill,
  registerOverlay,
  segmented,
  toggleSwitch,
} from "../dist/js/ui.js";

function makeCtx(role = "admin") {
  const api = new ApiClient();
  api.setCsrfToken("csrf");
  const state = createInitialState();
  state.auth = { authenticated: true, role, auth_mode: "token", tls_enabled: false };
  state.snapshot = makeSnapshot();
  const toasts = [];
  const navigated = [];
  const opened = [];
  let refreshed = 0;
  return {
    ctx: {
      state,
      api,
      isAdmin: () => state.auth?.role === "admin",
      navigate: (v, t) => navigated.push([v, t]),
      rerender: () => {},
      refreshView: async () => { refreshed += 1; },
      setTimeRange: async () => {},
      updatePrefs: () => {},
      openProcess: (pid) => opened.push(pid),
      toast: (o) => toasts.push(o),
      registerCleanup: () => {},
      signOut: async () => {},
      runExport: async () => {},
      getEdition: () => "rust",
      ...createMaskers(state),
    },
    toasts,
    navigated,
    opened,
    getRefreshed: () => refreshed,
  };
}

describe("ui, auth_view, modals, and process_drawer", () => {
  let env;
  beforeEach(() => {
    env = installHarness({ fetchHandler: makeDefaultRouter() });
  });
  afterEach(() => {
    closeAllOverlays();
    env.restore();
  });

  it("renders UI primitives, focus-trapped modals, drawers, toasts, palette, and shortcuts", async () => {
    assert.match(formatError(new ApiError(429, "rl", "Slow.", 5)), /Retry after 5s/);
    assert.equal(formatError(new ApiError(400, "bad", "Bad input")), "Bad input");
    assert.equal(formatError(new Error("Oops")), "Oops");
    assert.match(formatError("x"), /Unexpected error/);

    const p = pill("99%", "good", { small: true, bind: "x", bindColor: "pass_rate" });
    assert.equal(p.getAttribute("data-bind"), "x");
    const ms = metricSpan("12%", "cpu", "lower_is_better", "warn", "mono");
    assert.equal(ms.getAttribute("data-tone"), "warn");

    let cardClicks = 0;
    const c = card({ title: "T", subtitle: "S", iconName: "cpu", flush: true, cls: "extra", onClick: () => { cardClicks += 1; }, actions: [el("span", { text: "a" })] }, "raw", null);
    c.click();
    assert.equal(c.getAttribute("role"), "button");
    assert.equal(c.getAttribute("tabindex"), "0");
    c.dispatchEvent(new FakeEvent("keydown", { key: "Enter" }));
    c.dispatchEvent(new FakeEvent("keydown", { key: " " }));
    c.dispatchEvent(new FakeEvent("keydown", { key: "x" }));
    assert.equal(cardClicks, 3);
    assert.ok(card({}).children.length === 0);

    let kpiClicks = 0;
    const k = kpiCard({
      label: "CPU",
      readout: "10%",
      bindKey: "cpu",
      bindColor: "lower_is_better",
      tone: "good",
      toneValue: true,
      badgeText: "ok",
      subLeft: "L",
      subRight: "R",
      iconName: "cpu",
      onClick: () => { kpiClicks += 1; },
    });
    k.click();
    k.dispatchEvent(new FakeEvent("keydown", { key: "Enter" }));
    k.dispatchEvent(new FakeEvent("keydown", { key: "a" }));
    assert.equal(kpiClicks, 2);

    const kv = kvGrid([
      { key: "A", val: "1", tone: "good", bindKey: "a", bindColor: "pass_rate", mono: true },
      { key: "B", val: "2", tone: "warn" },
      { key: "C", val: "3" },
    ]);
    assert.equal(kv.children.length, 3);

    assert.equal(meter(null, "info", { size: "sm" }).getAttribute("aria-valuenow"), "0");
    assert.equal(meter(80, "warn", { size: "lg", markers: [{ at: 80 }, { at: 90, crit: true, label: "crit" }] }).querySelectorAll(".meter-mark").length, 2);
    assert.equal(notice("crit", "Err", "d").getAttribute("role"), "alert");
    assert.equal(notice("good", "Ok").getAttribute("role"), "status");
    assert.equal(notice("warn", "W").getAttribute("data-tone"), "warn");
    assert.equal(notice("info", "I").getAttribute("data-tone"), "info");
    assert.ok(emptyState("Empty", "Detail").textContent.includes("Detail"));
    assert.ok(loadingState().textContent.includes("Loading"));

    let copied = null;
    const cb = codeBlock("echo hi", (ok) => { copied = ok; });
    cb.querySelector("button").click();
    await flush();
    assert.equal(copied, true);
    await new Promise((r) => setTimeout(r, 1550));
    assert.ok(cb.querySelector("button").textContent.includes("Copy"));

    // adminButton checks viewer & disabled dynamically
    let adminRuns = 0;
    const vb = adminButton(false, "Act", { onClick: () => { adminRuns += 1; } });
    assert.equal(vb.disabled, true);
    assert.equal(vb.title, ADMIN_REQUIRED_HINT);
    vb.dispatchEvent(new FakeEvent("click"));
    assert.equal(adminRuns, 0);

    const ab = adminButton(true, "Act", { disabled: true, disabledReason: "Wait", onClick: () => { adminRuns += 1; } });
    ab.dispatchEvent(new FakeEvent("click"));
    assert.equal(adminRuns, 0);
    ab.disabled = false;
    ab.click();
    assert.equal(adminRuns, 1);

    // segmented & toggleSwitch
    let segVal = "a";
    const seg = segmented([{ id: "a", label: "A" }, { id: "b", label: "B", tone: "crit" }], "a", (v) => { segVal = v; });
    seg.children[0].click();
    seg.children[1].click();
    assert.equal(segVal, "b");
    let swVal = false;
    const sw = toggleSwitch(false, "On", (v) => { swVal = v; });
    const swInp = sw.querySelector("input");
    swInp.checked = true;
    swInp.dispatchEvent(new FakeEvent("change"));
    assert.equal(swVal, true);

    // Toasts (cap at 5, timer cleared on eviction & manual dismiss, action, auto-expire)
    const tm = new ToastManager(env.doc.body);
    let actionHit = false;
    for (let i = 0; i < 6; i += 1) {
      tm.show({ title: `T${i}`, message: "m", tone: i === 5 ? "crit" : "info", durationMs: i === 5 ? 15 : 60_000, actionLabel: "Go", onAction: () => { actionHit = true; } });
    }
    assert.equal(env.doc.querySelectorAll(".toast").length, 5);
    assert.equal(tm.timers.size, 5); // evicted toast timer cleared
    findByText(env.doc.querySelector(".toast"), "Go", "button").click();
    assert.equal(actionHit, true);
    assert.equal(tm.timers.size, 4); // dismissed toast timer cleared
    await new Promise((r) => setTimeout(r, 30));
    tm.destroy();

    // Modal focus trap, Escape, backdrop click, sizes
    const m = openModal({ title: "Test", size: "xl", body: [el("button", { text: "B1" })], footer: [el("button", { text: "B2" })] });
    const btns = m.dialog.querySelectorAll("button");
    btns[0].focus();
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab", shiftKey: true }));
    assert.equal(env.doc.activeElement, btns[btns.length - 1]);
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab", shiftKey: false }));
    assert.equal(env.doc.activeElement, btns[0]);
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "x" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Escape" }));
    m.close(); // idempotent

    // Modal with zero focusable elements (disable close btn) + backdrop click
    const mEmpty = openModal({ title: "NoFocus" });
    mEmpty.dialog.querySelector("button").disabled = true;
    const tabEv = new FakeEvent("keydown", { key: "Tab" });
    env.doc.dispatchEvent(tabEv);
    assert.equal(tabEv.defaultPrevented, true);
    mEmpty.dialog.parentNode.click();

    // Confirm modal replaces prior error notice on retry, then succeeds
    let fail = true;
    const cm = openConfirmModal({
      title: "Sure?",
      message: "Msg",
      danger: true,
      onApprove: async () => { if (fail) throw new Error("boom"); },
    });
    findByText(cm.footer, "Continue", "button").click();
    await flush();
    findByText(cm.footer, "Continue", "button").click();
    await flush();
    assert.equal(cm.body.querySelectorAll(".notice").length, 1);
    assert.ok(cm.body.textContent.includes("boom"));
    fail = false;
    findByText(cm.footer, "Continue", "button").click();
    await flush();
    assert.equal(env.doc.querySelector(".modal-backdrop"), null);

    // Drawer Escape & backdrop
    const dr = openDrawer("D", "sub");
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Escape" }));
    dr.close();
    const dr2 = openDrawer("D2", "sub");
    dr2.panel.parentNode.click();

    // LIFO overlay stack: Escape closes only top modal, keeping drawer open
    const trigger = el("button", { text: "Open" });
    env.doc.body.appendChild(trigger);
    trigger.focus();
    const stackedDrawer = openDrawer("Stacked", "sub");
    const stackedModal = openModal({ title: "Top" });
    assert.equal(hasOpenOverlay(), true);
    assert.equal(hasBlockingModal(), true);
    const esc1 = new FakeEvent("keydown", { key: "Escape" });
    env.doc.dispatchEvent(esc1);
    assert.equal(esc1.defaultPrevented, true);
    assert.equal(esc1.immediatePropagationStopped, true);
    assert.equal(stackedModal.dialog.isConnected, false);
    assert.equal(stackedDrawer.panel.isConnected, true);
    assert.equal(hasOpenOverlay(), true);
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Escape" }));
    assert.equal(stackedDrawer.panel.isConnected, false);
    assert.equal(hasOpenOverlay(), false);
    assert.equal(env.doc.activeElement, trigger);

    // Detached prevFocus is NOT re-focused on close
    const detached = el("button", { text: "Gone" });
    env.doc.body.appendChild(detached);
    detached.focus();
    const mDet = openModal({ title: "Det" });
    detached.remove();
    let detachedFocused = false;
    detached.focus = () => { detachedFocused = true; };
    mDet.close();
    assert.equal(detachedFocused, false);

    // trapFocus skips hidden/aria-hidden/display:none/offsetParent:null (unless fixed) and handles focus on dialog
    const hBtn = el("button", { text: "H", attrs: { hidden: true } });
    const ahBtn = el("button", { text: "AH", attrs: { "aria-hidden": "true" } });
    const dnBtn = el("button", { text: "DN", styles: { display: "none" } });
    const opBtn = el("button", { text: "OP" });
    opBtn.offsetParent = null;
    const fxBtn = el("button", { text: "FX", styles: { position: "fixed" } });
    fxBtn.offsetParent = null;
    const mTrap = openModal({ title: "Trap", body: [hBtn, ahBtn, dnBtn, opBtn, fxBtn] });
    mTrap.dialog.focus();
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab", shiftKey: true }));
    assert.equal(env.doc.activeElement, fxBtn);
    mTrap.dialog.focus();
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab", shiftKey: false }));
    assert.equal(env.doc.activeElement, mTrap.dialog.querySelector("button"));
    mTrap.close();

    // Custom registerOverlay whose close() does not unregister is still cleared by closeAllOverlays
    let customClosed = false;
    registerOverlay({ kind: "modal", close: () => { customClosed = true; } });
    closeAllOverlays();
    assert.equal(customClosed, true);
    assert.equal(hasOpenOverlay(), false);

    // Command palette navigation, focus trap, filter, empty, disabled, execute, backdrop
    let ran = "";
    const closePal = openCommandPalette([
      { id: "1", group: "G", label: "Alpha", hint: "h", iconName: "cpu", shortcut: "1", run: () => { ran = "alpha"; } },
      { id: "2", group: "G", label: "Beta", iconName: "ssd", run: () => { ran = "beta"; } },
      { id: "3", group: "G", label: "Locked", iconName: "lock", disabled: true, run: () => { ran = "no"; } },
    ]);
    assert.equal(hasOpenOverlay(), true);
    assert.equal(hasBlockingModal(), false);
    const pInp = env.doc.querySelector(".palette-input");
    pInp.focus();
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab", shiftKey: true }));
    assert.equal(env.doc.activeElement.textContent.trim(), "Beta");
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Tab", shiftKey: false }));
    assert.equal(env.doc.activeElement, pInp);
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "ArrowDown" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "ArrowUp" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "ArrowDown" }));
    env.doc.querySelectorAll(".palette-item")[1].dispatchEvent(new FakeEvent("mouseenter"));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Enter" }));
    assert.equal(ran, "beta");
    closePal();

    openCommandPalette([
      { id: "3", group: "G", label: "Locked", iconName: "lock", disabled: true, run: () => { ran = "no"; } },
    ]);
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Enter" }));
    assert.equal(ran, "beta");
    const pInp2 = env.doc.querySelector(".palette-input");
    pInp2.value = "zzzz";
    pInp2.dispatchEvent(new FakeEvent("input"));
    assert.ok(env.doc.querySelector(".palette-list").textContent.includes("No matching"));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "Escape" }));

    openCommandPalette([{ id: "1", group: "G", label: "One", iconName: "cpu", run: () => {} }]);
    env.doc.querySelector(".palette-backdrop").click();

    // Shortcuts modal
    const sm = openShortcutsModal();
    assert.ok(sm.body.textContent.includes("Toggle privacy mask"));
    findByText(sm.footer, "Done", "button").click();
  });

  it("handles sign-in view validation, show/hide toggle, and 401/403/429/500/network errors", async () => {
    const api = new ApiClient();
    let authed = null;
    let cycled = 0;
    renderAuthView(env.appRoot, {
      api,
      auth: { authenticated: false, role: null, auth_mode: "token", tls_enabled: true },
      healthz: { status: "ok", version: "1.2.0", edition: "python", uptime_sec: 5 },
      theme: "alabaster",
      initialMessage: "Expired",
      onCycleTheme: () => { cycled += 1; },
      onAuthenticated: (r) => { authed = r; },
    });
    assert.ok(env.appRoot.textContent.includes("Expired"));
    assert.ok(env.appRoot.textContent.includes("TLS active"));
    assert.ok(env.appRoot.textContent.includes("Python v1.2.0"));

    env.appRoot.querySelector(".auth-theme-row button").click();
    assert.equal(cycled, 1);

    const inp = env.doc.getElementById("agy-token-input");
    const eye = env.appRoot.querySelector(".auth-eye-btn");
    eye.click();
    assert.equal(inp.getAttribute("type"), "text");
    eye.click();
    assert.equal(inp.getAttribute("type"), "password");

    const form = env.appRoot.querySelector("form");
    // Empty submit
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Access token required"));

    // 401
    inp.value = "bad";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Invalid access token"));
    assert.equal(inp.value, "");

    // 429 with and without Retry-After
    env.setFetch(async (r) => r.url.endsWith("/csrf") ? jsonResponse({ csrf_token: "c" }) : jsonResponse({ error_code: "rl", message: "Too many" }, 429, { "Retry-After": "9" }));
    inp.value = "tok";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Wait 9 seconds"));

    env.setFetch(async (r) => r.url.endsWith("/csrf") ? jsonResponse({ csrf_token: "c" }) : jsonResponse({ error_code: "rl", message: "Too many" }, 429));
    inp.value = "tok";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Wait a moment"));

    // 403, 500, network
    env.setFetch(async (r) => r.url.endsWith("/csrf") ? jsonResponse({ csrf_token: "c" }) : jsonResponse({ error_code: "csrf", message: "Bad CSRF" }, 403));
    inp.value = "tok";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Bad CSRF"));

    env.setFetch(async (r) => r.url.endsWith("/csrf") ? jsonResponse({ csrf_token: "c" }) : jsonResponse({ error_code: "err", message: "Down" }, 500));
    inp.value = "tok";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Down"));

    env.setFetch(async () => { throw new TypeError("offline"); });
    inp.value = "tok";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.ok(env.appRoot.textContent.includes("Connection error"));

    // Success & zero token in localStorage
    env.setFetch(makeDefaultRouter({ authenticated: false }));
    inp.value = "good-secret-token";
    form.dispatchEvent(new FakeEvent("submit"));
    await flush();
    assert.equal(authed.role, "admin");
    assert.equal(env.storage._map.size, 0);

    // Contrast theme & null healthz branch
    renderAuthView(env.appRoot, {
      api,
      auth: null,
      healthz: null,
      theme: "contrast",
      onCycleTheme: () => {},
      onAuthenticated: () => {},
    });
    assert.ok(env.appRoot.textContent.includes("Loopback HTTP"));
  });

  it("exercises all specialized modals (health, memory, protect, probe, remediate, exclusion, restore)", async () => {
    const { ctx, toasts, navigated } = makeCtx("admin");
    ctx.state.prefs.privacyMask = true;

    // Health breakdown with factors, masking, and empty
    const hb = openHealthBreakdownModal(
      {
        score: 72,
        grade: "watch",
        factors: [{ id: "x", label: "Log", category: "ssd", penalty: 28, severity: "warning", detail: "See /Users/example/log on WORKSTATION-01" }],
      },
      ctx.mask,
    );
    assert.ok(hb.body.textContent.includes("72 / 100"));
    assert.ok(hb.body.textContent.includes("~/log on host-hidden"));
    findByText(hb.footer, "Close", "button").click();
    const hb0 = openHealthBreakdownModal({ score: 100, grade: "healthy", factors: [] });
    assert.ok(hb0.body.textContent.includes("No active penalties"));
    hb0.close();

    // Memory guide
    const mg = openMemoryGuideModal();
    assert.ok(mg.body.textContent.includes("1.8 TB"));
    findByText(mg.footer, "Got it", "button").click();

    // Protect mode modal
    let protectedOn = false;
    const pm = openProtectModeModal(async () => { protectedOn = true; });
    findByText(pm.footer, "Enable Protect mode", "button").click();
    await flush();
    assert.equal(protectedOn, true);

    // Probe log modal: empty path shows inline notice, min=200, masked readOnly keeps real path, unmasked editable, async close
    const prEmpty = openProbeLogModal(ctx, "");
    const durInp = prEmpty.body.querySelector('input[aria-label="Duration in milliseconds"]');
    assert.equal(durInp.getAttribute("min"), "200");
    findByTextContains(prEmpty.body, "Run burst probe").click();
    assert.ok(prEmpty.body.textContent.includes("Log path required"));
    prEmpty.close();

    const pr = openProbeLogModal(ctx, "/Users/example/.gemini/task-1.log");
    const prPathInp = pr.body.querySelector('input[aria-label="Log file path"]');
    assert.equal(prPathInp.readOnly, true);
    assert.equal(prPathInp.value, "~/.gemini/task-1.log");
    assert.ok(pr.body.textContent.includes("Turn off Privacy Mask to edit paths"));
    pr.body.querySelector('input[aria-label="Duration in milliseconds"]').value = "200";
    findByTextContains(pr.body, "Run burst probe").click();
    await flush();
    const probeReq = env.requests.filter((r) => r.url === "/api/v1/antigravity/probe-log").pop();
    assert.equal(JSON.parse(probeReq.body).path, "/Users/example/.gemini/task-1.log");
    assert.equal(JSON.parse(probeReq.body).duration_ms, 200);
    assert.ok(pr.body.textContent.includes("Truncation Detected"));

    env.setFetch(async () => jsonResponse({ error_code: "forbidden", message: "Outside root /Users/example/x" }, 403));
    findByTextContains(pr.body, "Run burst probe").click();
    await flush();
    assert.ok(pr.body.textContent.includes("Outside root ~/x"));
    findByText(pr.footer, "Close", "button").click();

    // Unmasked probe modal + close before async resolve and reject (no ResizeObserver leak)
    ctx.state.prefs.privacyMask = false;
    let resolveProbe;
    env.setFetch(() => new Promise((r) => { resolveProbe = r; }));
    const roBefore = env.resizeObservers.length;
    const prAsync = openProbeLogModal(ctx, "");
    const prAsyncInp = prAsync.body.querySelector('input[aria-label="Log file path"]');
    assert.equal(prAsyncInp.readOnly, false);
    prAsyncInp.value = "/Users/example/.gemini/task-1.log";
    findByTextContains(prAsync.body, "Run burst probe").click();
    prAsync.close();
    resolveProbe(await makeDefaultRouter()({ url: "/api/v1/antigravity/probe-log", method: "POST", body: "{}" }));
    await flush();
    assert.equal(env.resizeObservers.length, roBefore);

    let rejectProbe;
    env.setFetch(() => new Promise((_r, rej) => { rejectProbe = rej; }));
    const prAsyncErr = openProbeLogModal(ctx, "/Users/example/.gemini/task-1.log");
    findByTextContains(prAsyncErr.body, "Run burst probe").click();
    prAsyncErr.close();
    rejectProbe(new Error("late fail"));
    await flush();
    assert.equal(prAsyncErr.body.textContent.includes("late fail"), false);
    ctx.state.prefs.privacyMask = true;

    // Remediation modal: dry-run -> toggle gzip -> apply -> toast action
    env.setFetch(makeDefaultRouter());
    let done = false;
    const rm = openRemediationModal(ctx, {
      kind: "quarantine_task_log",
      paths: ["/Users/example/.gemini/task-1.log"],
      title: "Quarantine log",
      onDone: () => { done = true; },
    });
    await flush();
    const gz = rm.body.querySelector('input[type="checkbox"]');
    gz.checked = false;
    gz.dispatchEvent(new FakeEvent("change"));
    const applyBtn = findByTextContains(rm.footer, "Quarantine files");
    assert.equal(applyBtn.disabled, false);
    applyBtn.click();
    await flush();
    assert.equal(done, true);
    toasts[toasts.length - 1].onAction();
    assert.equal(navigated[0][0], "guardrails");

    // Remediation modal: dry-run error and apply error
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "nope" }, 400));
    const rmErr = openRemediationModal(ctx, { kind: "quarantine_task_log", paths: ["/a"], title: "Err" });
    await flush();
    assert.ok(rmErr.body.textContent.includes("nope"));
    findByText(rmErr.footer, "Cancel", "button").click();

    let remCall = 0;
    env.setFetch(async (req) => {
      remCall += 1;
      if (remCall === 1) return makeDefaultRouter()(req);
      return jsonResponse({ error_code: "e", message: "apply boom" }, 500);
    });
    const rmErr2 = openRemediationModal(ctx, { kind: "quarantine_task_log", paths: ["/a"], title: "Err2" });
    await flush();
    findByTextContains(rmErr2.footer, "Quarantine files").click();
    await flush();
    findByTextContains(rmErr2.footer, "Quarantine files").click();
    await flush();
    assert.ok(rmErr2.body.textContent.includes("apply boom"));
    assert.equal(rmErr2.body.querySelectorAll('.notice[data-tone="crit"]').length, 1);
    rmErr2.close();

    // Remediation / exclusion / restore closed before dry-run settles
    let relDry;
    env.setFetch(() => new Promise((r) => { relDry = r; }));
    const rmEarly = openRemediationModal(ctx, { kind: "quarantine_task_log", paths: ["/a"], title: "Early" });
    rmEarly.close();
    relDry(jsonResponse({ kind: "quarantine_task_log", dry_run: true, results: [], total_reclaimed_bytes: 0, audit_seq: null }));
    await flush();

    // Exclusion preview modal: success + preview error + apply error
    env.setFetch(makeDefaultRouter());
    let applied = false;
    const ex = openExclusionPreviewModal(ctx, "/Users/example/src/repo", "antigravityignore", () => { applied = true; });
    await flush();
    findByText(ex.footer, "Apply exclusions", "button").click();
    await flush();
    assert.equal(applied, true);

    env.setFetch(async () => jsonResponse({ error_code: "e", message: "bad dir" }, 403));
    const exErr = openExclusionPreviewModal(ctx, "/bad", "geminiignore");
    await flush();
    assert.ok(exErr.body.textContent.includes("bad dir"));
    findByText(exErr.footer, "Cancel", "button").click();

    let exCall = 0;
    env.setFetch(async (req) => (++exCall === 1 ? makeDefaultRouter()(req) : jsonResponse({ error_code: "e", message: "write fail" }, 500)));
    const exErr2 = openExclusionPreviewModal(ctx, "/Users/example/src/repo", "vscode_settings");
    await flush();
    findByText(exErr2.footer, "Apply exclusions", "button").click();
    await flush();
    assert.ok(exErr2.body.textContent.includes("write fail"));
    exErr2.close();

    // Restore modal: success + dry-run error + restore error
    env.setFetch(makeDefaultRouter());
    const qItem = makeQuarantineResponse().items[0];
    let restored = false;
    const rs = openRestoreModal(ctx, qItem, () => { restored = true; });
    await flush();
    findByTextContains(rs.footer, "Restore file").click();
    await flush();
    assert.equal(restored, true);

    env.setFetch(async () => jsonResponse({ error_code: "e", message: "missing" }, 404));
    const rsErr = openRestoreModal(ctx, qItem);
    await flush();
    assert.ok(rsErr.body.textContent.includes("missing"));
    findByText(rsErr.footer, "Cancel", "button").click();

    let rsCall = 0;
    env.setFetch(async (req) => (++rsCall === 1 ? makeDefaultRouter()(req) : jsonResponse({ error_code: "e", message: "exists" }, 409)));
    const rsErr2 = openRestoreModal(ctx, qItem);
    await flush();
    findByTextContains(rsErr2.footer, "Restore file").click();
    await flush();
    assert.ok(rsErr2.body.textContent.includes("exists"));
    rsErr2.close();
  });

  it("renders process inspector drawer for normal, protected, and error PIDs", async () => {
    const { ctx, opened, toasts, getRefreshed } = makeCtx("admin");
    const d1 = openProcessDrawer(ctx, 4201);
    await flush();
    assert.ok(d1.panel.textContent.includes("language_server"));
    // Force kill is not in allowed_actions -> disabled
    assert.equal(findByText(d1.body, "Force kill (SIGKILL)", "button").disabled, true);
    // Toggle dry-run and click Lower priority
    const dryToggle = d1.body.querySelector('input[type="checkbox"]');
    dryToggle.checked = true;
    dryToggle.dispatchEvent(new FakeEvent("change"));
    findByText(d1.body, "Lower priority", "button").click();
    const modal = env.doc.querySelector(".modal-dialog");
    assert.ok(modal.textContent.includes("Dry-run enabled"));
    findByText(modal, "Run dry-run", "button").click();
    await flush();
    assert.equal(getRefreshed(), 1);
    assert.ok(toasts[0].title.includes("dry_run"));

    // Click parent lineage node
    findByTextContains(d1.body, "launchd (1)").click();
    assert.deepEqual(opened, [1]);

    // Click child node
    const d1b = openProcessDrawer(ctx, 4201);
    await flush();
    findByTextContains(d1b.body, "agy-helper (4202)").click();
    assert.deepEqual(opened, [1, 4202]);

    // Protected PID 1 (!io_available renders Unavailable with neutral tone, never good)
    const dSys = openProcessDrawer(ctx, 1);
    await flush();
    assert.ok(dSys.body.textContent.includes("Protected by safety interlock"));
    assert.equal(findByText(dSys.body, "Lower priority", "button").disabled, true);
    const writeRateItem = dSys.body.querySelectorAll(".kv-item").find((n) => n.textContent.startsWith("Write rate"));
    assert.equal(writeRateItem.querySelector(".kv-val").textContent, "Unavailable");
    assert.equal(writeRateItem.querySelector(".kv-val").getAttribute("data-tone"), "neutral");
    dSys.close();

    // Close drawer before processDetail resolves or rejects -> no ResizeObserver/chart leak
    let resolveDetail;
    env.setFetch(() => new Promise((r) => { resolveDetail = r; }));
    const roCount = env.resizeObservers.length;
    const dEarly = openProcessDrawer(ctx, 4201);
    dEarly.close();
    resolveDetail(await makeDefaultRouter()({ url: "/api/v1/processes/4201", method: "GET" }));
    await flush();
    assert.equal(env.resizeObservers.length, roCount);

    let rejectDetail;
    env.setFetch(() => new Promise((_r, rej) => { rejectDetail = rej; }));
    const dEarlyErr = openProcessDrawer(ctx, 4201);
    dEarlyErr.close();
    rejectDetail(new Error("gone"));
    await flush();
    assert.equal(dEarlyErr.body.textContent.includes("gone"), false);

    // 404 error
    env.setFetch(async () => jsonResponse({ error_code: "not_found", message: "Exited" }, 404));
    const dErr = openProcessDrawer(ctx, 99999);
    await flush();
    assert.ok(dErr.body.textContent.includes("Exited"));
    dErr.close();
  });

  it("handles openComponentUpdateModal across viewer, cli_update, open_app, manual_only, errors, and close guards", async () => {
    const sampleItem = {
      component: "agy_cli",
      display_name: "Antigravity CLI (agy)",
      installed: true,
      version: "1.5.30",
      path: "/Users/example/.gemini/bin/agy",
      fixed_version: "1.5.31",
      status: "vulnerable",
      installed_at_ms: null,
      binary_mtime_ms: null,
      binary_inode: null,
      advisory_ids: ["AGY-ADV-2026-001"],
    };
    const sampleAdv = [
      {
        id: "AGY-ADV-2026-001",
        title: "Task log rewrite",
        severity: "critical",
        category: "ssd_wear",
        summary: "Rewrites task log.",
        components: [],
        remediation: "Upgrade agy.",
        references: [],
      },
    ];
    const baseResp = (over = {}) => ({
      ok: true,
      component: "agy_cli",
      display_name: "Antigravity CLI (agy)",
      installed: true,
      installed_version: "1.5.30",
      fixed_version: "1.5.31",
      dry_run: true,
      method: "cli_update",
      supported: true,
      outcome: "dry_run",
      message: "Dry run ready at /Users/example/.gemini/bin/agy",
      command_display: ["/Applications/Visual Studio Code.app/code", "--force"],
      manual_steps: ["Reload editor."],
      docs_url: "https://antigravity.google/",
      warning: "Check release notes.",
      requires_restart_of_pids: [],
      exit_code: null,
      output_excerpt: "",
      new_version: null,
      rescan_recommended: false,
      audit_seq: 11,
      ...over,
    });

    // 1. Viewer role: no POST issued, shows admin required + disabled button
    const { ctx: vctx } = makeCtx("viewer");
    env.requests.length = 0;
    const mv = openComponentUpdateModal(vctx, { ...sampleItem, installed: false, status: "not_installed", fixed_version: null, advisory_ids: [] }, sampleAdv);
    await flush();
    assert.equal(env.requests.filter((r) => r.url === "/api/v1/antigravity/update-component").length, 0);
    assert.ok(mv.body.textContent.includes("Admin access required"));
    assert.equal(findByText(mv.footer, "Run update", "button").disabled, true);
    findByText(mv.footer, "Close", "button").click();

    // 2. Admin cli_update: dry_run -> execute -> updated -> preflight restart (success & error)
    const { ctx, toasts, navigated } = makeCtx("admin");
    ctx.state.prefs.privacyMask = true;
    let refreshed = 0;
    ctx.refreshView = async () => { refreshed += 1; };
    let rescanned = 0;
    env.setFetch(async (req) => {
      if (req.url === "/api/v1/antigravity/update-component") {
        const body = JSON.parse(req.body);
        if (body.dry_run) return jsonResponse(baseResp());
        return jsonResponse(baseResp({
          dry_run: false,
          outcome: "updated",
          message: "Updated from 1.5.30 to 1.5.31",
          exit_code: 0,
          new_version: "1.5.31",
          output_excerpt: "Installed 1.5.31",
          requires_restart_of_pids: [4201],
        }));
      }
      if (req.url === "/api/v1/cycle/preflight") {
        return jsonResponse({ checked_at_ms: 1, active_hot_logs: 0, active_wal_bytes: 0, plans: [] });
      }
      return makeDefaultRouter()(req);
    });
    const m1 = openComponentUpdateModal(ctx, sampleItem, sampleAdv, async () => { rescanned += 1; });
    await flush();
    assert.ok(m1.body.textContent.includes("~/.gemini/bin/agy"));
    assert.ok(m1.body.textContent.includes('"/Applications/Visual Studio Code.app/code" --force'));
    assert.ok(m1.body.textContent.includes("Task log rewrite"));
    assert.ok(m1.body.querySelector('a[rel="noopener noreferrer"]'));
    findByText(m1.footer, "Run update", "button").click();
    await flush();
    assert.equal(refreshed, 1);
    assert.ok(m1.body.textContent.includes("1.5.30 → 1.5.31"));
    assert.ok(m1.body.textContent.includes("Installed 1.5.31"));
    assert.ok(toasts.some((t) => t.title === "Component updated"));
    findByTextContains(m1.body, "Preflight restart (1)").click();
    await flush();
    assert.ok(navigated.some((n) => n === "guardrails" || n[0] === "guardrails"));

    // Preflight restart failure branch
    env.setFetch(async (req) => {
      if (req.url === "/api/v1/antigravity/update-component") {
        return jsonResponse(baseResp({ requires_restart_of_pids: [999] }));
      }
      if (req.url === "/api/v1/cycle/preflight") {
        return jsonResponse({ error_code: "err", message: "preflight boom" }, 500);
      }
      return makeDefaultRouter()(req);
    });
    const mPfErr = openComponentUpdateModal(ctx, sampleItem, sampleAdv);
    await flush();
    findByTextContains(mPfErr.body, "Preflight restart (1)").click();
    await flush();
    assert.ok(toasts.some((t) => t.title === "Preflight failed"));
    mPfErr.close();

    // 3. open_app -> Open app to update -> opened_app -> Rescan now
    env.setFetch(async (req) => {
      const body = JSON.parse(req.body);
      if (body.dry_run) return jsonResponse(baseResp({ method: "open_app", command_display: ["/usr/bin/open", "-a", "/Applications/Antigravity.app"] }));
      return jsonResponse(baseResp({ dry_run: false, method: "open_app", outcome: "opened_app", exit_code: 0, rescan_recommended: true }));
    });
    const mOpen = openComponentUpdateModal(ctx, { ...sampleItem, version: null, fixed_version: null }, sampleAdv, async () => { rescanned += 1; });
    await flush();
    findByText(mOpen.footer, "Open app to update", "button").click();
    await flush();
    assert.ok(mOpen.body.textContent.includes("Application opened"));
    findByText(mOpen.footer, "Rescan now", "button").click();
    await flush();
    assert.equal(rescanned, 1);

    // 4. manual_only -> shows Rescan now, no Run update
    env.setFetch(async () => jsonResponse(baseResp({ method: "manual_only", supported: false, command_display: null, docs_url: "javascript:alert(1)", warning: null, audit_seq: null, manual_steps: [] })));
    const mMan = openComponentUpdateModal(ctx, { ...sampleItem, fixed_version: null, status: "check_daemon" }, []);
    await flush();
    assert.ok(mMan.body.textContent.includes("Manual update required"));
    assert.equal(mMan.body.querySelector("a"), null);
    assert.equal(mMan.footer.textContent.includes("Run update"), false);
    mMan.close();

    // 5. Failed execution -> Retry update, then execute HTTP error -> Retry update
    let attempt = 0;
    env.setFetch(async (req) => {
      const body = JSON.parse(req.body);
      if (body.dry_run) return jsonResponse(baseResp());
      attempt += 1;
      if (attempt === 1) return jsonResponse(baseResp({ ok: false, dry_run: false, outcome: "failed", exit_code: 1, output_excerpt: "err" }));
      return jsonResponse({ error_code: "conflict", message: "already running" }, 409);
    });
    const mFail = openComponentUpdateModal(ctx, sampleItem, []);
    await flush();
    findByText(mFail.footer, "Run update", "button").click();
    await flush();
    assert.ok(mFail.body.textContent.includes("Update failed"));
    findByText(mFail.footer, "Retry update", "button").click();
    await flush();
    assert.ok(mFail.body.textContent.includes("Update request failed"));
    mFail.close();

    // 6. Initial dry-run rejection & async close guards (dry-run resolve/reject + execute resolve/reject)
    env.setFetch(async () => jsonResponse({ error_code: "bad", message: "dry fail" }, 500));
    const mDryErr = openComponentUpdateModal(ctx, sampleItem, []);
    await flush();
    assert.ok(mDryErr.body.textContent.includes("Dry-run failed"));
    mDryErr.close();

    let resDry;
    env.setFetch(() => new Promise((r) => { resDry = r; }));
    const mClose1 = openComponentUpdateModal(ctx, sampleItem, []);
    mClose1.close();
    resDry(jsonResponse(baseResp()));
    await flush();

    let rejDry;
    env.setFetch(() => new Promise((_r, rej) => { rejDry = rej; }));
    const mClose2 = openComponentUpdateModal(ctx, sampleItem, []);
    mClose2.close();
    rejDry(new Error("closed"));
    await flush();

    let resExec;
    env.setFetch((req) => {
      if (JSON.parse(req.body).dry_run) return Promise.resolve(jsonResponse(baseResp()));
      return new Promise((r) => { resExec = r; });
    });
    const mClose3 = openComponentUpdateModal(ctx, sampleItem, []);
    await flush();
    findByText(mClose3.footer, "Run update", "button").click();
    mClose3.close();
    resExec(jsonResponse(baseResp({ dry_run: false, outcome: "up_to_date", new_version: "1.5.30" })));
    await flush();

    let rejExec;
    env.setFetch((req) => {
      if (JSON.parse(req.body).dry_run) return Promise.resolve(jsonResponse(baseResp()));
      return new Promise((_r, rej) => { rejExec = rej; });
    });
    const mClose4 = openComponentUpdateModal(ctx, sampleItem, []);
    await flush();
    findByText(mClose4.footer, "Run update", "button").click();
    mClose4.close();
    rejExec(new Error("exec closed"));
    await flush();

    // 7. up_to_date polarity: vulnerable -> warn, rescan_recommended/null -> warn, patched -> good, open_app failure -> Retry opening app
    env.setFetch(async (req) => {
      if (JSON.parse(req.body).dry_run) return jsonResponse(baseResp({ installed_version: null }));
      return jsonResponse(baseResp({ dry_run: false, outcome: "up_to_date", installed_version: null, new_version: "1.5.31", exit_code: 0 }));
    });
    const mUp = openComponentUpdateModal(ctx, sampleItem, []);
    await flush();
    findByText(mUp.footer, "Run update", "button").click();
    await flush();
    assert.ok(mUp.body.textContent.includes("None → 1.5.31"));
    assert.ok(mUp.body.textContent.includes("No newer version installed"));
    assert.equal(mUp.body.querySelector(".notice").getAttribute("data-tone"), "warn");
    mUp.close();

    env.setFetch(async (req) => {
      if (JSON.parse(req.body).dry_run) return jsonResponse(baseResp());
      return jsonResponse(baseResp({ dry_run: false, outcome: "up_to_date", new_version: null, rescan_recommended: true, exit_code: 0 }));
    });
    const mUpNull = openComponentUpdateModal(ctx, { ...sampleItem, status: "patched" }, []);
    await flush();
    findByText(mUpNull.footer, "Run update", "button").click();
    await flush();
    assert.ok(mUpNull.body.textContent.includes("Rescan to verify version"));
    assert.equal(mUpNull.body.querySelector(".notice").getAttribute("data-tone"), "warn");
    mUpNull.close();

    env.setFetch(async (req) => {
      if (JSON.parse(req.body).dry_run) return jsonResponse(baseResp());
      return jsonResponse(baseResp({ dry_run: false, outcome: "up_to_date", new_version: "1.5.31", rescan_recommended: false, exit_code: 0 }));
    });
    const mUpOk = openComponentUpdateModal(ctx, { ...sampleItem, status: "patched" }, []);
    await flush();
    findByText(mUpOk.footer, "Run update", "button").click();
    await flush();
    assert.ok(mUpOk.body.textContent.includes("Already up to date"));
    assert.equal(mUpOk.body.querySelector(".notice").getAttribute("data-tone"), "good");
    mUpOk.close();

    env.setFetch(async (req) => {
      if (JSON.parse(req.body).dry_run) return jsonResponse(baseResp({ method: "open_app" }));
      return jsonResponse(baseResp({ ok: false, dry_run: false, method: "open_app", outcome: "failed", exit_code: 1 }));
    });
    const mOpenFail = openComponentUpdateModal(ctx, sampleItem, []);
    await flush();
    findByText(mOpenFail.footer, "Open app to update", "button").click();
    await flush();
    assert.ok(findByText(mOpenFail.footer, "Retry opening app", "button"));
    mOpenFail.close();
  });
});
