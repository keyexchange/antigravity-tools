// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FakeEvent, findByText, findByTextContains, flush, installHarness, jsonResponse } from "./helpers/dom_harness.mjs";
import { makeAlert, makeDefaultRouter, makeSnapshot } from "./helpers/sample_data.mjs";
import { AgyGuardApp, VIEW_LIST } from "../dist/js/app.js";
import { closeAllOverlays, hasOpenOverlay, openDrawer, openModal } from "../dist/js/ui.js";

describe("AgyGuardApp and main entrypoint", () => {
  let env;
  beforeEach(() => {
    env = installHarness({ fetchHandler: makeDefaultRouter() });
  });
  afterEach(() => {
    closeAllOverlays();
    env.restore();
  });

  it("boots unauthenticated, handles auth error, cycles theme, and signs in", async () => {
    env.setFetch(async (req) => {
      if (req.url === "/api/v1/auth/status") return jsonResponse({ error_code: "e", message: "Auth down" }, 503);
      return makeDefaultRouter({ authenticated: false })(req);
    });
    const app = new AgyGuardApp(env.appRoot, { onReload: () => {} });
    await app.boot();
    assert.ok(env.appRoot.textContent.includes("Auth down"));
    // Keys ignored while unauthenticated
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "2" }));
    assert.equal(app.state.activeView, "overview");
    // Cycle theme on auth screen
    env.appRoot.querySelector(".auth-theme-row button").click();
    assert.equal(app.state.prefs.theme, "alabaster");

    // Sign in
    env.setFetch(makeDefaultRouter({ authenticated: false }));
    env.doc.getElementById("agy-token-input").value = "admin-tok";
    env.appRoot.querySelector("form").dispatchEvent(new FakeEvent("submit"));
    await flush(6);
    assert.equal(app.isAdmin(), true);
    assert.ok(env.appRoot.querySelector(".shell"));
    app.destroy();
  });

  it("hydrates all 9 views, isolates view errors, handles SSE, shortcuts, palette, and logout", async () => {
    env.location.hash = "#ssd";
    let reloaded = 0;
    const app = new AgyGuardApp(env.appRoot, { onReload: () => { reloaded += 1; }, streamBaseDelayMs: 15 });
    await app.boot();
    assert.equal(app.state.activeView, "ssd");

    // Visit all 9 views
    for (const v of VIEW_LIST) {
      app.navigate(v.id, v.id === "antigravity" ? "versions" : undefined);
      await flush(6);
      assert.equal(app.state.activeView, v.id);
    }

    // Hashchange navigation
    env.location.hash = "#memory";
    env.window.dispatchEvent(new FakeEvent("hashchange"));
    await flush(4);
    assert.equal(app.state.activeView, "memory");

    // Time range switch (success + error)
    await app.setTimeRange("24h");
    assert.equal(app.state.prefs.timeRange, "24h");
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "hist fail" }, 500));
    await app.setTimeRange("7d");
    await app.refreshView("memory");
    assert.ok(app.state.viewErrors.memory);
    env.setFetch(makeDefaultRouter());

    // Isolated render error (corrupt snapshot)
    app.state.activeView = "overview";
    app.state.snapshot = { bad: true };
    app.renderActiveView();
    assert.ok(env.appRoot.textContent.includes("Isolated view error"));
    findByText(env.appRoot, "Retry view", "button").click();
    await flush(6);
    assert.ok(env.appRoot.textContent.includes("Host health score"));

    // SSE open, snapshot (including while editing input), alert with chime + notification, heartbeat
    const es = env.eventSources[0];
    es.emitOpen();
    assert.equal(app.state.streamStatus, "live");
    es.emit("heartbeat", "{}");
    assert.ok(app.state.lastHeartbeatMs > 0);

    const s2 = makeSnapshot({ captured_at_ms: 1_765_800_005_000 });
    s2.alerts_summary.open_count = 0;
    s2.self_budget.memory_only = true;
    s2.settings_summary.guard_mode = "protect";
    es.emit("snapshot", s2);
    assert.ok(env.appRoot.querySelector(".budget-pill").textContent.includes("RAM only"));

    // Editing inside main skips rerender
    app.navigate("ssd");
    await flush(4);
    const numInp = env.appRoot.querySelector('#main-content input[type="number"]');
    numInp.focus();
    const s3 = makeSnapshot({ captured_at_ms: 1_765_800_009_000 });
    s3.settings_summary.guard_mode = "dry_run";
    es.emit("snapshot", s3);
    assert.equal(env.doc.activeElement, numInp);
    numInp.blur();

    env.FakeNotification.permission = "granted";
    app.updatePrefs({ alertChime: true, notifications: true });
    es.emit("alert", makeAlert({ severity: "critical" }));
    assert.equal(env.audioCalls.length, 1);
    assert.equal(env.notifications.length, 1);
    findByText(env.doc.querySelector(".toast-stack"), "View", "button").click();
    await flush(4);
    assert.equal(app.state.activeView, "alerts");

    // Topbar buttons: sample-rate, meeting guard, mask, pause, refresh, theme, budget, mobile menu, rail collapse
    const sampleSel = env.appRoot.querySelector('select[aria-label="Sample interval"]');
    sampleSel.value = "5";
    sampleSel.dispatchEvent(new FakeEvent("change"));
    await flush();
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "sr fail" }, 500));
    sampleSel.value = "10";
    sampleSel.dispatchEvent(new FakeEvent("change"));
    await app.toggleMeetingGuard();
    await flush();
    env.setFetch(makeDefaultRouter());

    app.navigate("guardrails");
    await flush(4);
    env.appRoot.querySelector('button[aria-label="Toggle Meeting Guard"]').click();
    await flush();
    env.appRoot.querySelector('button[aria-label="Toggle privacy mask"]').click();
    assert.equal(app.state.prefs.privacyMask, true);
    env.appRoot.querySelector('button[aria-label="Pause or resume stream"]').click();
    assert.equal(app.state.streamStatus, "paused");
    env.appRoot.querySelector('button[aria-label="Pause or resume stream"]').click();
    env.appRoot.querySelector('button[aria-label="Refresh view"]').click();
    env.appRoot.querySelector('button[aria-label="Cycle theme"]').click();
    env.appRoot.querySelector('button[aria-label="Cycle theme"]').click();
    env.appRoot.querySelector('button[aria-label="Collapse sidebar"]').click();
    env.appRoot.querySelector('button[aria-label="Toggle sidebar"]').click();
    env.appRoot.querySelector('button[aria-label="Open navigation menu"]').click();
    assert.equal(app.state.mobileMenuOpen, true);
    env.appRoot.querySelector(".rail-backdrop").click();
    assert.equal(app.state.mobileMenuOpen, false);
    findByText(env.appRoot.querySelector(".mobile-nav"), "More", "button").click();
    assert.equal(app.state.mobileMenuOpen, true);
    env.appRoot.querySelector(".mobile-nav-btn").click();
    env.appRoot.querySelector(".budget-pill").click();
    env.appRoot.querySelector(".rail-brand").click();
    env.appRoot.querySelector('button[aria-label="Keyboard shortcuts"]').click();
    env.doc.querySelector(".modal-backdrop").click();
    await flush(4);

    // System theme reacts to matchMedia change
    app.updatePrefs({ theme: "system" });
    env.setMedia("(prefers-color-scheme: light)", true);
    assert.equal(env.doc.documentElement.getAttribute("data-theme"), "alabaster");

    // Keyboard shortcuts
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "3" }));
    assert.equal(app.state.activeView, "antigravity");
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "/" }));
    assert.equal(app.state.activeView, "processes");
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "p" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "P" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "r" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "m" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "t" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "[" }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "a", ctrlKey: true }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "1", target: { tagName: "INPUT" } }));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "?" }));
    // Ignored while modal open
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "1" }));
    env.doc.querySelector(".modal-backdrop").click();

    // Command palette toggle + run every action command
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "k", metaKey: true }));
    assert.ok(env.doc.querySelector(".palette-dialog"));
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "k", metaKey: true }));
    assert.equal(env.doc.querySelector(".palette-dialog"), null);

    const runPalette = async (label) => {
      app.showCommandPalette();
      const btn = findByTextContains(env.doc.querySelector(".palette-list"), label);
      assert.ok(btn, `Missing palette item: ${label}`);
      btn.click();
      await flush(4);
    };
    await runPalette("Run Antigravity scan");
    await runPalette("Verify audit SHA-256 chain");
    await runPalette("Flush storage rollups now");
    await runPalette("Run write-amplification benchmark");
    await runPalette("Export redacted Markdown report");
    await runPalette("Export redacted JSON report");
    await runPalette("Export redacted CSV report");
    await runPalette("Cycle color theme");
    await runPalette("Toggle privacy mask");
    await runPalette("Toggle Meeting Guard");
    await runPalette("Toggle compact density");
    await runPalette("Pause live stream");
    await runPalette("Resume live stream");
    await runPalette("Keyboard shortcuts");
    env.doc.querySelector(".modal-backdrop")?.click();
    await runPalette("language_server");
    env.doc.querySelector(".drawer-backdrop")?.click();
    await runPalette("Overview");

    // Copy export (format-specific toast) + export error + palette action errors
    await app.runExport("markdown", true, true);
    assert.ok(env.doc.querySelector(".toast-stack").textContent.includes("Copied Markdown summary"));
    await app.runExport("json", true, true);
    assert.ok(env.doc.querySelector(".toast-stack").textContent.includes("Copied JSON summary"));
    env.setFetch(async () => jsonResponse({ error_code: "e", message: "fail" }, 500));
    await app.runExport("json", true);
    await runPalette("Run Antigravity scan");
    await runPalette("Verify audit SHA-256 chain");
    await runPalette("Flush storage rollups now");
    await runPalette("Run write-amplification benchmark");
    env.setFetch(makeDefaultRouter());

    // Palette button in topbar
    env.appRoot.querySelector(".cmd-trigger").click();
    env.doc.querySelector(".palette-backdrop").click();

    // Sign out (including error-safe logout)
    env.setFetch(async () => { throw new Error("net"); });
    await app.signOut();
    assert.equal(reloaded, 1);
    assert.equal(app.state.snapshot, null);
    app.destroy();
  });

  it("handles viewer role, SSE session expiry, 401 handler, and main.js startApp", async () => {
    env.setFetch(makeDefaultRouter({ role: "viewer" }));
    const app = new AgyGuardApp(env.appRoot, { onReload: () => {}, streamBaseDelayMs: 50 });
    await app.boot();
    assert.equal(app.isAdmin(), false);
    assert.ok(env.appRoot.textContent.includes("Read-only"));
    await app.toggleMeetingGuard(); // no-op for viewer

    // Disconnect while server temporarily unreachable (stays authed)
    env.setFetch(async () => { throw new Error("down"); });
    env.eventSources[env.eventSources.length - 1].emitError();
    await flush(4);
    assert.equal(app.state.auth.authenticated, true);

    // Disconnect when session expired -> returns to sign-in
    env.setFetch(makeDefaultRouter({ authenticated: false }));
    await new Promise((r) => setTimeout(r, 70));
    env.eventSources[env.eventSources.length - 1].emitError();
    await flush(4);
    assert.ok(env.appRoot.querySelector(".auth-card"));
    app.destroy();

    // Default onReload calls window.location.reload() and clean logout succeeds
    env.setFetch(makeDefaultRouter());
    const app2 = new AgyGuardApp(env.appRoot);
    await app2.boot();
    // Click a ranked process row in Overview to open the drawer via ViewContext.openProcess
    env.appRoot.querySelector(".rank-row").click();
    await flush(4);
    assert.ok(env.doc.querySelector(".drawer-panel"));
    env.doc.querySelector(".drawer-backdrop").click();
    // Click rail item & time-range button
    env.appRoot.querySelector(".rail-item").click();
    findByText(env.appRoot.querySelector('[aria-label="History time range"]'), "15m", "button").click();
    await flush(4);
    // Throwing cleanup callback does not abort teardown of remaining handles
    let secondCleaned = false;
    app2.viewCleanups.push(() => { secondCleaned = true; });
    app2.viewCleanups.push(() => { throw new Error("cleanup boom"); });
    app2.renderActiveView();
    assert.equal(secondCleaned, true);
    // Clean logout (HTTP 200) via rail Sign out button
    await app2.signOut();
    assert.equal(env.getReloadCount(), 1);
    app2.destroy();

    // 401 triggers session lost & restricted window.location.hash is handled safely
    env.setFetch(makeDefaultRouter());
    const origLoc = env.window.location;
    Object.defineProperty(env.window, "location", {
      configurable: true,
      get() { throw new Error("restricted"); },
    });
    const app3 = new AgyGuardApp(env.appRoot, { onReload: () => {} });
    await app3.boot();
    app3.navigate("cpu");
    await flush(4);
    assert.equal(app3.state.activeView, "cpu");
    Object.defineProperty(env.window, "location", { configurable: true, writable: true, value: origLoc });
    env.setFetch(async () => jsonResponse({ error_code: "unauth", message: "no" }, 401));
    await app3.refreshView("cpu");
    assert.ok(env.appRoot.querySelector(".auth-card"));
    app3.destroy();

    // main.js entrypoint
    env.setFetch(makeDefaultRouter());
    const mainMod = await import("../dist/js/main.js");
    await flush(4);
    assert.equal(mainMod.startApp("missing-id"), null);
    const started = mainMod.startApp("app");
    assert.ok(started instanceof AgyGuardApp);
    await flush(4);
    started.destroy();
    const origDoc = globalThis.document;
    delete globalThis.document;
    assert.equal(mainMod.startApp("app"), null);
    globalThis.document = origDoc;
  });

  it("handles v1.1.0 overlay cleanup, shortcut blocking, syncShell caching, races, and focus restore", async () => {
    const app = new AgyGuardApp(env.appRoot, { onReload: () => {} });
    await app.boot();
    const es = env.eventSources[env.eventSources.length - 1];

    // aria-current is "page" on active item and omitted on inactive items
    const railItems = env.appRoot.querySelectorAll(".rail-item");
    assert.equal(railItems[0].getAttribute("aria-current"), "page");
    assert.equal(railItems[1].getAttribute("aria-current"), null);

    // syncShell does NOT rebuild rangeSlot/modeSlot/roleSlot/button SVGs when state is unchanged
    const rangeSegBefore = env.appRoot.querySelector('[aria-label="History time range"]');
    const maskSvgBefore = env.appRoot.querySelector('button[aria-label="Toggle privacy mask"]').firstElementChild;
    const pauseSvgBefore = env.appRoot.querySelector('button[aria-label="Pause or resume stream"]').firstElementChild;
    const themeSvgBefore = env.appRoot.querySelector('button[aria-label="Cycle theme"]').firstElementChild;
    const sSame = makeSnapshot({ captured_at_ms: 1_765_800_020_000 });
    es.emit("snapshot", sSame);
    assert.equal(env.appRoot.querySelector('[aria-label="History time range"]'), rangeSegBefore);
    assert.equal(env.appRoot.querySelector('button[aria-label="Toggle privacy mask"]').firstElementChild, maskSvgBefore);
    assert.equal(env.appRoot.querySelector('button[aria-label="Pause or resume stream"]').firstElementChild, pauseSvgBefore);
    assert.equal(env.appRoot.querySelector('button[aria-label="Cycle theme"]').firstElementChild, themeSvgBefore);

    // Custom sample_interval_sec appends dynamic option; focused sampleSelect is not overwritten
    const sampleSel = env.appRoot.querySelector('select[aria-label="Sample interval"]');
    const sCustom = makeSnapshot({ captured_at_ms: 1_765_800_022_000 });
    sCustom.settings_summary.sample_interval_sec = 15;
    es.emit("snapshot", sCustom);
    assert.equal(sampleSel.value, "15");
    assert.ok(sampleSel.children.some((o) => o.value === "15"));
    sampleSel.focus();
    sampleSel.value = "5";
    const sCustom2 = makeSnapshot({ captured_at_ms: 1_765_800_024_000 });
    sCustom2.settings_summary.sample_interval_sec = 30;
    es.emit("snapshot", sCustom2);
    assert.equal(sampleSel.value, "5");
    sampleSel.blur();

    // Active chart hover skips full main rerender on SSE snapshot
    const mainFirst = env.appRoot.querySelector("#main-content").firstElementChild;
    const chartBox = env.appRoot.querySelector("#main-content .chart-box");
    chartBox.setAttribute("data-chart-active", "true");
    es.emit("snapshot", makeSnapshot({ captured_at_ms: 1_765_800_026_000 }));
    assert.equal(env.appRoot.querySelector("#main-content").firstElementChild, mainFirst);
    chartBox.removeAttribute("data-chart-active");

    // Alert toast & desktop notification are masked when privacyMask is on
    env.FakeNotification.permission = "granted";
    app.updatePrefs({ privacyMask: true, notifications: true });
    es.emit("alert", makeAlert({ title: "Alert on WORKSTATION-01", summary: "Path /Users/example/a by alex" }));
    const lastNotif = env.notifications[env.notifications.length - 1];
    assert.ok(lastNotif.title.includes("host-hidden"));
    assert.ok(lastNotif.body.includes("~/a by user-hidden"));
    assert.equal(env.doc.querySelector(".toast-stack").textContent.includes("/Users/example"), false);

    // Drawer blocks global shortcuts AND Cmd/Ctrl+K
    const dr = openDrawer("Inspect", "sub");
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "2" }));
    assert.equal(app.state.activeView, "overview");
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "k", metaKey: true }));
    assert.equal(env.doc.querySelector(".palette-dialog"), null);
    dr.close();

    // '/' and refreshView preserve #agy-proc-search focus and selectionStart/selectionEnd
    env.doc.dispatchEvent(new FakeEvent("keydown", { key: "/" }));
    const procInp = env.doc.getElementById("agy-proc-search");
    procInp.value = "lang";
    procInp.setSelectionRange(1, 3);
    procInp.focus();
    await app.refreshView("processes");
    const procInpAfter = env.doc.getElementById("agy-proc-search");
    assert.equal(env.doc.activeElement, procInpAfter);
    assert.equal(procInpAfter.selectionStart, 1);
    assert.equal(procInpAfter.selectionEnd, 3);

    // Stale refreshView and setTimeRange responses are discarded
    let resolveSlowSnap;
    let resolveSlowHist;
    let snapCall = 0;
    let histCall = 0;
    const baseRouter = makeDefaultRouter();
    env.setFetch(async (req) => {
      if (req.url === "/api/v1/snapshot") {
        snapCall += 1;
        if (snapCall === 1) return new Promise((r) => { resolveSlowSnap = r; });
        return jsonResponse(makeSnapshot({ sample_seq: 999, captured_at_ms: 1_765_800_050_000 }));
      }
      if (req.url.startsWith("/api/v1/history")) {
        histCall += 1;
        if (histCall === 1) return new Promise((r) => { resolveSlowHist = r; });
      }
      return baseRouter(req);
    });
    const slowRefresh = app.refreshView("processes");
    const fastRefresh = app.refreshView("processes");
    await fastRefresh;
    resolveSlowSnap(jsonResponse(makeSnapshot({ sample_seq: 111, captured_at_ms: 1_765_800_040_000 })));
    await slowRefresh;
    assert.equal(app.state.snapshot.sample_seq, 999);

    const slowRange = app.setTimeRange("1m");
    const fastRange = app.setTimeRange("6h");
    await fastRange;
    resolveSlowHist(jsonResponse({ range: "1m", tier: "ring", points: [], smart_points: [], daily_writers: [] }));
    await slowRange;
    assert.equal(app.state.history.range, "6h");

    // Stale setTimeRange rejection is also suppressed
    let rejectSlowHist;
    let rCall = 0;
    env.setFetch(async (req) => {
      if (req.url.startsWith("/api/v1/history")) {
        rCall += 1;
        if (rCall === 1) return new Promise((_r, rej) => { rejectSlowHist = rej; });
      }
      return baseRouter(req);
    });
    const slowErr = app.setTimeRange("5m");
    const fastOk = app.setTimeRange("1h");
    await fastOk;
    rejectSlowHist(new Error("stale-hist-err"));
    await slowErr;
    assert.equal(env.doc.querySelector(".toast-stack").textContent.includes("stale-hist-err"), false);

    // Session loss (401) closes all open overlays
    openDrawer("D", "s");
    openModal({ title: "M" });
    assert.equal(hasOpenOverlay(), true);
    env.setFetch(async () => jsonResponse({ error_code: "unauth", message: "expired" }, 401));
    await app.refreshView("processes");
    assert.equal(hasOpenOverlay(), false);
    assert.ok(env.appRoot.querySelector(".auth-card"));

    // destroy() closes overlays and clears unauthorized handler
    openModal({ title: "Leftover" });
    app.destroy();
    assert.equal(hasOpenOverlay(), false);
    assert.equal(app.api.onUnauthorized, null);
  });
});
