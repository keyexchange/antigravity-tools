// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FakeEvent, flush, installHarness, jsonResponse, textResponse } from "./helpers/dom_harness.mjs";
import { makeAlert, makeDefaultRouter, makeSnapshot } from "./helpers/sample_data.mjs";

import { APP_VERSION, DEFAULT_TBW_PRESETS, SAMPLE_INTERVAL_OPTIONS, TIME_RANGES } from "../dist/js/types.js";
import { appendChildren, clear, copyText, csvCell, downloadText, el, isEditableTarget, safeHref, setStyles, setText, svgEl, toCsv } from "../dist/js/dom.js";
import { createBrandMark, icon } from "../dist/js/icons.js";
import {
  EMPTY_DASH,
  categoryLabel,
  clamp,
  editionLabel,
  fmtAxisTime,
  fmtBps,
  fmtBytes,
  fmtBytesDecimal,
  fmtDateTime,
  fmtDays,
  fmtDurationSec,
  fmtHash,
  fmtJson,
  fmtNum,
  fmtPct,
  fmtRatio,
  fmtRelative,
  fmtSigned,
  fmtTemp,
  fmtTime,
  fmtWatts,
  gradeLabel,
  isFiniteNum,
  maskHost,
  maskOrigin,
  maskPath,
  maskSerial,
  maskText,
  maskUser,
  plural,
  smartSourceLabel,
  themeLabel,
  titleCase,
} from "../dist/js/format.js";
import {
  applyMetricBinding,
  applyTone,
  toneDelta,
  toneForGrade,
  toneForPressure,
  toneForSeverity,
  toneHigherIsBetter,
  toneLowerIsBetter,
} from "../dist/js/polarity.js";
import {
  PREFS_STORAGE_KEY,
  applyPrefsToDocument,
  defaultPrefs,
  loadPrefs,
  nextTheme,
  playAlertChime,
  prefersReducedMotion,
  requestNotificationPermission,
  resolveTheme,
  savePrefs,
  sendDesktopNotification,
} from "../dist/js/prefs.js";
import { ApiClient, ApiError, TelemetryStream } from "../dist/js/api.js";
import { RING_MAX_POINTS, bindChartZoom, createInitialState, createMaskers, fuzzyScore, pushSnapshotRings, resetSessionState } from "../dist/js/state.js";

describe("core modules", () => {
  let env;
  beforeEach(() => {
    env = installHarness({ fetchHandler: makeDefaultRouter() });
  });
  afterEach(() => {
    env.restore();
  });

  it("exports contract constants in types.js", () => {
    const repoVersion = readFileSync(new URL("../../VERSION", import.meta.url), "utf8").trim();
    assert.equal(APP_VERSION, repoVersion);
    assert.equal(APP_VERSION, "1.2.0");
    assert.equal(TIME_RANGES.length, 10);
    assert.deepEqual(SAMPLE_INTERVAL_OPTIONS, [1, 2, 5, 10, 30]);
    assert.equal(DEFAULT_TBW_PRESETS.length, 6);
  });

  it("builds safe DOM and SVG elements and blocks inline style/on* attrs", async () => {
    let clicked = 0;
    const node = el(
      "div",
      {
        cls: "box",
        id: "b1",
        title: "tip",
        text: "hello",
        attrs: {
          "aria-label": "lbl",
          disabled: false,
          hidden: true,
          empty: null,
          style: "color:red",
          onclick: "evil()",
        },
        data: { bind: "k", skip: undefined },
        styles: { width: "50%" },
        on: {
          click: (_ev, target) => {
            if (target === node) clicked += 1;
          },
          focus: undefined,
        },
      },
      null,
      undefined,
      false,
      " world",
      el("span", { text: "!" }),
    );
    assert.equal(node.getAttribute("style"), null);
    assert.equal(node.getAttribute("onclick"), null);
    assert.equal(node.getAttribute("hidden"), "");
    assert.equal(node.getAttribute("data-bind"), "k");
    assert.equal(node.getAttribute("data-skip"), null);
    assert.equal(node.style.getPropertyValue("width"), "50%");
    assert.equal(node.textContent, "hello world!");
    node.click();
    assert.equal(clicked, 1);

    setStyles(node, { height: "10px" });
    assert.equal(node.style.getPropertyValue("height"), "10px");
    setText(node, "same");
    setText(node, "same");
    assert.equal(node.textContent, "same");
    appendChildren(node, ["+"]);
    assert.equal(node.textContent, "same+");
    clear(node);
    assert.equal(node.textContent, "");

    const svg = svgEl("svg", { viewBox: "0 0 24 24", style: "x", onload: "y" }, svgEl("circle", { r: 4 }));
    assert.equal(svg.namespaceURI, "http://www.w3.org/2000/svg");
    assert.equal(svg.getAttribute("style"), null);
    assert.equal(svg.getAttribute("onload"), null);
    assert.equal(svg.children.length, 1);
    const bareSvg = svgEl("g");
    assert.equal(bareSvg.children.length, 0);

    assert.equal(safeHref("https://example.com/a"), "https://example.com/a");
    assert.equal(safeHref("http://127.0.0.1:8765/x"), "http://127.0.0.1:8765/x");
    assert.equal(safeHref("javascript:void(0)"), null);
    assert.equal(safeHref("data:text/html,hi"), null);
    assert.equal(safeHref("not a url"), null);

    assert.equal(isEditableTarget(null), false);
    assert.equal(isEditableTarget({ isContentEditable: true }), true);
    assert.equal(isEditableTarget({ tagName: "input" }), true);
    assert.equal(isEditableTarget({ tagName: "TEXTAREA" }), true);
    assert.equal(isEditableTarget({ tagName: "SELECT" }), true);
    assert.equal(isEditableTarget({ tagName: "DIV" }), false);
    assert.equal(isEditableTarget({}), false);

    assert.equal(await copyText("abc"), true);
    assert.equal(env.clipboard.text, "abc");
    env.clipboard.shouldFail = true;
    assert.equal(await copyText("def"), false);
    globalThis.navigator = {};
    assert.equal(await copyText("ghi"), false);

    downloadText("out.csv", "a,b\n", "text/csv");
    assert.equal(env.downloads.length, 1);
    await new Promise((r) => setTimeout(r, 1050));
    assert.equal(env.revokedUrls.length, 1);

    assert.equal(csvCell(null), "");
    assert.equal(csvCell("=CMD()"), "'=CMD()");
    assert.equal(csvCell("+5"), "'+5");
    assert.equal(csvCell("-42"), "-42");
    assert.equal(csvCell(-3.14), "-3.14");
    assert.equal(csvCell("-1+1"), "'-1+1");
    assert.equal(csvCell("-CMD()"), "'-CMD()");
    assert.equal(csvCell(-Infinity), "'-Infinity");
    assert.equal(csvCell('a,"b"'), '"a,""b"""');
    assert.equal(toCsv(["h1", "h2"], [["x", 1]]), "h1,h2\r\nx,1\r\n");
  });

  it("renders icons and animated brand mark", () => {
    const ic = icon("overview", "icon-sm");
    assert.equal(ic.className, "icon icon-sm");
    assert.ok(ic.children.length > 0);
    const ic2 = icon("zap");
    assert.equal(ic2.className, "icon");
    const bm = createBrandMark("critical", 40);
    assert.equal(bm.getAttribute("data-grade"), "critical");
    assert.equal(createBrandMark().getAttribute("data-grade"), "healthy");
  });

  it("formats numbers, bytes, times, hashes, JSON, and privacy masks", () => {
    assert.equal(isFiniteNum(5), true);
    assert.equal(isFiniteNum(NaN), false);
    assert.equal(fmtBytes(null), EMPTY_DASH);
    assert.equal(fmtBytes(512), "512 B");
    assert.equal(fmtBytes(-2048), "-2.0 KiB");
    assert.equal(fmtBytes(150 * 1024 * 1024), "150 MiB");
    assert.equal(fmtBytesDecimal(null), EMPTY_DASH);
    assert.equal(fmtBytesDecimal(500), "500 B");
    assert.equal(fmtBytesDecimal(-2500), "-2.5 KB");
    assert.equal(fmtBytesDecimal(1_500_000_000_000, 2), "1.50 TB");
    assert.equal(fmtBytesDecimal(200_000_000_000), "200 GB");
    assert.equal(fmtBps(null), EMPTY_DASH);
    assert.equal(fmtBps(1024), "1.0 KiB/s");
    assert.equal(fmtPct(null), EMPTY_DASH);
    assert.equal(fmtPct(12.34, 1), "12.3%");
    assert.equal(fmtNum(null), EMPTY_DASH);
    assert.equal(fmtNum(""), EMPTY_DASH);
    assert.equal(fmtNum(NaN), EMPTY_DASH);
    assert.equal(fmtNum(12345), "12,345");
    assert.equal(fmtNum("1234"), "1,234");
    assert.equal(fmtNum("99999999999999999999"), "99999999999999999999");
    assert.equal(fmtNum("abc"), "abc");
    assert.equal(fmtRatio(null), EMPTY_DASH);
    assert.equal(fmtRatio(1.234), "1.23x");
    assert.equal(fmtRatio(12.34), "12.3x");
    assert.equal(fmtRatio(123.4), "123x");
    assert.equal(fmtTemp(null), EMPTY_DASH);
    assert.equal(fmtTemp(40), "40.0 °C");
    assert.equal(fmtWatts(null), EMPTY_DASH);
    assert.equal(fmtWatts(15.2), "15.2 W");
    assert.equal(fmtSigned(null), EMPTY_DASH);
    assert.equal(fmtSigned(2.5, 1, "%"), "+2.5%");
    assert.equal(fmtSigned(-1.5, 1, "%"), "-1.5%");
    assert.equal(fmtDurationSec(-1), EMPTY_DASH);
    assert.equal(fmtDurationSec(45), "45s");
    assert.equal(fmtDurationSec(125), "2m 5s");
    assert.equal(fmtDurationSec(7320), "2h 2m");
    assert.equal(fmtDurationSec(90_000), "1d 1h");
    assert.equal(fmtDays(-1), EMPTY_DASH);
    assert.equal(fmtDays(40_000), "> 100 yr");
    assert.equal(fmtDays(730.5), "2.0 yr");
    assert.equal(fmtDays(60), "60 d");
    assert.equal(fmtDays(5.2), "5.2 d");
    assert.equal(fmtTime(0), EMPTY_DASH);
    assert.match(fmtTime(1_765_800_000_000), /^\d{2}:\d{2}:\d{2}$/);
    assert.equal(fmtDateTime(null), EMPTY_DASH);
    assert.match(fmtDateTime(1_765_800_000_000), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
    assert.match(fmtAxisTime(1_765_800_000_000, 86_400_000 * 5), /^\d{2}-\d{2}$/);
    assert.match(fmtAxisTime(1_765_800_000_000, 60_000), /^\d{2}:\d{2}:\d{2}$/);
    assert.match(fmtAxisTime(1_765_800_000_000, 3_600_000), /^\d{2}:\d{2}$/);
    const now = 1_000_000_000;
    assert.equal(fmtRelative(null, now), EMPTY_DASH);
    assert.equal(fmtRelative(now - 1000, now), "just now");
    assert.equal(fmtRelative(now - 30_000, now), "30s ago");
    assert.equal(fmtRelative(now - 300_000, now), "5m ago");
    assert.equal(fmtRelative(now - 7_200_000, now), "2h ago");
    assert.equal(fmtRelative(now - 200_000_000, now), "2d ago");
    assert.equal(fmtHash(""), EMPTY_DASH);
    assert.equal(fmtHash("abcdef", 12), "abcdef");
    assert.equal(fmtHash("0123456789abcdef0123", 6), "012345...0123");
    assert.equal(fmtJson(null), "{}");
    assert.equal(fmtJson('{"a":1}'), '{\n  "a": 1\n}');
    assert.equal(fmtJson("not-json"), "not-json");
    assert.equal(fmtJson({ b: 2 }), '{\n  "b": 2\n}');
    assert.equal(clamp(NaN, 1, 5), 1);
    assert.equal(clamp(9, 1, 5), 5);

    assert.equal(maskPath("", true), EMPTY_DASH);
    assert.equal(maskPath("/Users/example/a", false), "/Users/example/a");
    assert.equal(maskPath("/Users/example/a /home/sam/b C:\\Users\\pat\\c", true), "~/a ~/b ~\\c");
    assert.equal(maskHost(null, true), EMPTY_DASH);
    assert.equal(maskHost("ws-1", false), "ws-1");
    assert.equal(maskHost("ws-1", true), "host-hidden");
    assert.equal(maskUser(null, true), EMPTY_DASH);
    assert.equal(maskUser("alex", false), "alex");
    assert.equal(maskUser("alex", true), "user-hidden");
    assert.equal(maskSerial(null, true), EMPTY_DASH);
    assert.equal(maskSerial("****1234", false), "****1234");
    assert.equal(maskSerial("****1234", true), "••••••••");
    assert.equal(maskText(null, true), EMPTY_DASH);
    assert.equal(maskText("hi alex", false, "ws", "alex"), "hi alex");
    assert.equal(maskText("/Users/example on ws-1 by alex", true, "ws-1", "alex"), "~ on host-hidden by user-hidden");
    assert.equal(maskText("WS-1.LOCAL vs ws-1Xlocal", true, "ws-1.local", "alex"), "host-hidden vs ws-1Xlocal");
    assert.equal(maskOrigin("http://127.0.0.1:8765", false), "http://127.0.0.1:8765");
    assert.equal(maskOrigin("http://127.0.0.1:8765", true), "http://host-hidden:8765");
    assert.equal(maskOrigin("https://my-mac.local", true), "https://host-hidden");
    assert.equal(maskOrigin("not-a-url", true), "http://host-hidden");

    for (const c of ["antigravity", "agent_mcp", "vm_container", "browser", "companion", "build_index", "system", "other"]) {
      assert.ok(categoryLabel(c).length > 0);
    }
    assert.equal(categoryLabel("custom"), "custom");
    assert.equal(categoryLabel(""), "Other");
    assert.equal(editionLabel("rust"), "Rust");
    assert.equal(editionLabel("python"), "Python");
    assert.equal(editionLabel(null), "Local");
    assert.equal(gradeLabel("healthy"), "Healthy");
    assert.equal(gradeLabel("watch"), "Watch");
    assert.equal(gradeLabel("degraded"), "Degraded");
    assert.equal(gradeLabel("critical"), "Critical");
    assert.equal(gradeLabel("x"), "Unknown");
    assert.equal(titleCase(""), EMPTY_DASH);
    assert.equal(titleCase("dry_run"), "Dry Run");
    assert.equal(titleCase("ssd_io_nvme_cpu_wal_fd_ram"), "SSD I/O NVMe CPU WAL FD RAM");
    assert.equal(plural(1, "daemon"), "1 daemon");
    assert.equal(plural(4, "daemon"), "4 daemons");
    assert.equal(plural(2, "process", "processes"), "2 processes");
    assert.equal(themeLabel("obsidian"), "Obsidian");
    assert.equal(themeLabel("alabaster"), "Alabaster");
    assert.equal(themeLabel("contrast"), "High Contrast");
    assert.equal(themeLabel("system"), "System");
    assert.equal(themeLabel("custom_theme"), "Custom Theme");
    assert.equal(smartSourceLabel("iokit_nvme_smart"), "IOKit NVMe SMART");
    assert.equal(smartSourceLabel("linux_nvme_ioctl"), "Linux NVMe");
    assert.equal(smartSourceLabel("smartctl"), "smartctl");
    assert.equal(smartSourceLabel(""), "Unavailable");
    assert.equal(smartSourceLabel(null), "Unavailable");
    assert.equal(smartSourceLabel("vendor_driver"), "Vendor Driver");
  });

  it("computes runtime polarity tones and applies bindings", () => {
    assert.equal(toneLowerIsBetter(null, 50, 80), "neutral");
    assert.equal(toneLowerIsBetter(10, 50, 80), "good");
    assert.equal(toneLowerIsBetter(50, 50, 80), "warn");
    assert.equal(toneLowerIsBetter(80, 50, 80), "crit");
    assert.equal(toneHigherIsBetter(null, 20, 10), "neutral");
    assert.equal(toneHigherIsBetter(30, 20, 10), "good");
    assert.equal(toneHigherIsBetter(15, 20, 10), "warn");
    assert.equal(toneHigherIsBetter(5, 20, 10), "crit");
    assert.equal(toneDelta(0), "neutral");
    assert.equal(toneDelta(null), "neutral");
    assert.equal(toneDelta(1), "good");
    assert.equal(toneDelta(-1), "crit");
    assert.equal(toneDelta(1, true), "warn");
    assert.equal(toneDelta(-1, true), "good");
    assert.equal(toneForGrade("healthy"), "good");
    assert.equal(toneForGrade("watch"), "warn");
    assert.equal(toneForGrade("degraded"), "warn");
    assert.equal(toneForGrade("critical"), "crit");
    assert.equal(toneForGrade("other"), "neutral");
    assert.equal(toneForSeverity("critical"), "crit");
    assert.equal(toneForSeverity("warning"), "warn");
    assert.equal(toneForSeverity("patched"), "good");
    assert.equal(toneForSeverity("dry_run"), "info");
    assert.equal(toneForSeverity(null), "neutral");
    assert.equal(toneForPressure(null), "neutral");
    assert.equal(toneForPressure(1), "good");
    assert.equal(toneForPressure(2), "warn");
    assert.equal(toneForPressure(4), "crit");

    const span = el("span");
    applyTone(span, "warn");
    assert.equal(span.getAttribute("data-tone"), "warn");
    applyMetricBinding(span, "cpu.total_pct", "lower_is_better", "crit");
    assert.equal(span.getAttribute("data-bind"), "cpu.total_pct");
    assert.equal(span.getAttribute("data-bind-color"), "lower_is_better");
    assert.equal(span.getAttribute("data-tone"), "crit");
  });

  it("loads/saves allow-listed prefs, themes, audio chime, and notifications", async () => {
    assert.equal(loadPrefs().theme, "obsidian");
    env.storage.setItem(PREFS_STORAGE_KEY, "null");
    assert.equal(loadPrefs().theme, "obsidian");
    env.storage.setItem(PREFS_STORAGE_KEY, "{bad");
    assert.equal(loadPrefs().theme, "obsidian");
    env.storage.setItem(
      PREFS_STORAGE_KEY,
      JSON.stringify({
        theme: "alabaster",
        density: "compact",
        privacyMask: true,
        railCollapsed: true,
        notifications: true,
        alertChime: true,
        timeRange: "24h",
        token: "should-not-persist",
      }),
    );
    const loaded = loadPrefs();
    assert.equal(loaded.theme, "alabaster");
    assert.equal(loaded.density, "compact");
    assert.equal(loaded.privacyMask, true);
    assert.equal(loaded.timeRange, "24h");
    assert.equal("token" in loaded, false);

    savePrefs({ ...loaded, theme: "bogus", density: "bogus", timeRange: "bogus" });
    const raw = JSON.parse(env.storage.getItem(PREFS_STORAGE_KEY));
    assert.equal(raw.theme, "obsidian");
    assert.equal(raw.density, "comfortable");
    assert.equal(raw.timeRange, "1h");
    assert.equal(raw.token, undefined);

    savePrefs(defaultPrefs());
    env.storage.throwOnSet = true;
    savePrefs(defaultPrefs());
    env.storage.throwOnSet = false;
    env.storage.throwOnGet = true;
    assert.equal(loadPrefs().theme, "obsidian");
    env.storage.throwOnGet = false;

    assert.equal(resolveTheme("contrast"), "contrast");
    assert.equal(resolveTheme("system"), "obsidian");
    env.setMedia("(prefers-color-scheme: light)", true);
    assert.equal(resolveTheme("system"), "alabaster");
    assert.equal(applyPrefsToDocument({ ...defaultPrefs(), theme: "system", density: "compact" }), "alabaster");
    assert.equal(env.doc.documentElement.getAttribute("data-theme"), "alabaster");
    assert.equal(nextTheme("obsidian"), "alabaster");
    assert.equal(nextTheme("system"), "obsidian");
    assert.equal(prefersReducedMotion(), false);
    env.setMedia("(prefers-reduced-motion: reduce)", true);
    assert.equal(prefersReducedMotion(), true);

    const origMM = globalThis.matchMedia;
    globalThis.matchMedia = () => { throw new Error("nope"); };
    assert.equal(resolveTheme("system"), "obsidian");
    assert.equal(prefersReducedMotion(), false);
    globalThis.matchMedia = origMM;

    assert.equal(playAlertChime(false), true);
    assert.equal(playAlertChime(true), true);
    assert.equal(env.audioCalls.length, 2);
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(env.audioCalls[0].closed, true);

    const origAC = globalThis.AudioContext;
    globalThis.AudioContext = class { constructor() { throw new Error("no audio"); } };
    assert.equal(playAlertChime(false), false);
    delete globalThis.AudioContext;
    assert.equal(playAlertChime(false), false);
    globalThis.AudioContext = origAC;

    env.FakeNotification.permission = "default";
    assert.equal(sendDesktopNotification("t", "b"), false);
    assert.equal(await requestNotificationPermission(), true);
    assert.equal(await requestNotificationPermission(), true);
    assert.equal(sendDesktopNotification("t", "b"), true);
    assert.equal(env.notifications.length, 1);
    env.FakeNotification.throwOnCreate = true;
    assert.equal(sendDesktopNotification("t", "b"), false);
    env.FakeNotification.throwOnCreate = false;
    env.FakeNotification.permission = "denied";
    assert.equal(await requestNotificationPermission(), false);
    env.FakeNotification.permission = "default";
    env.FakeNotification.throwOnRequest = true;
    assert.equal(await requestNotificationPermission(), false);
    const origN = globalThis.Notification;
    delete globalThis.Notification;
    assert.equal(await requestNotificationPermission(), false);
    globalThis.Notification = origN;
  });

  it("calls all ApiClient endpoints, attaches CSRF, and handles errors", async () => {
    const api = new ApiClient();
    let unauthCalls = 0;
    api.setUnauthorizedHandler(() => { unauthCalls += 1; });
    api.setCsrfToken("x");
    assert.equal(api.getCsrfToken(), "x");
    api.setCsrfToken(null);
    assert.equal(api.getCsrfToken(), null);

    await api.healthz();
    const st = await api.authStatus();
    assert.equal(st.authenticated, true);
    assert.equal(api.getCsrfToken(), "csrf-session-1");

    const login = await api.login("admin-tok");
    assert.equal(login.csrf_token, "csrf-session-2");
    const loginReq = env.requests.find((r) => r.url === "/api/v1/auth/login");
    assert.equal(loginReq.headers["X-CSRF-Token"], "csrf-pre-1");

    await api.snapshot();
    await api.history("6h");
    await api.ssd();
    await api.processes({ category: "antigravity", q: "ls", orphans_only: true });
    await api.processes();
    await api.processDetail(4201);
    await api.processAction(4201, { action: "renice", nice_delta: 10 });
    await api.antigravity();
    await api.scanAntigravity(true);
    await api.probeLog("/Users/example/.gemini/task-1.log");
    await api.auditWorkspace("/Users/example/src/repo");
    await api.applyWorkspaceExclusions("/Users/example/src/repo", "antigravityignore");
    await api.remediate({ kind: "quarantine_task_log", paths: ["/Users/example/.gemini/t.log"] });
    await api.quarantine();
    await api.restoreQuarantine("q-1");
    await api.cyclePreflight([4201]);
    await api.cycleExecute({ pids: [4201] });
    await api.alerts({ state: "open" });
    await api.alerts();
    await api.setAlertState("alrt-1", "muted", 60);
    await api.setAlertState("alrt-1", "resolved");
    await api.policies();
    await api.updatePolicies({ guard_mode: "dry_run" });
    await api.audit();
    await api.verifyAudit();
    await api.storage();
    await api.storageAction("flush");
    await api.settings();
    await api.updateSettings({ rated_tbw: 1200 });
    const exp = await api.exportReport("markdown", true);
    assert.equal(exp.filename, "report.md");
    assert.equal(exp.sha256, "e".repeat(64));

    // Export without Content-Disposition or Content-Type
    env.setFetch(async () => textResponse("{}", 200, {}));
    const exp2 = await api.exportReport("json", false);
    assert.equal(exp2.filename, "agy-guard-report.json");

    // Export 401 (plain) and 429 (JSON error envelope)
    env.setFetch(async () => textResponse("no", 401));
    await assert.rejects(() => api.exportReport("csv"), ApiError);
    assert.equal(unauthCalls, 1);
    env.setFetch(async () => jsonResponse({ error_code: "export_busy", message: "Try later" }, 429, { "Retry-After": "7" }));
    await assert.rejects(
      () => api.exportReport("json"),
      (err) => err instanceof ApiError && err.errorCode === "export_busy" && err.message === "Try later" && err.retryAfterSec === 7,
    );

    // 204, empty 200, non-JSON 200, and invalid JSON 200 guards
    env.setFetch(async () => textResponse("", 204));
    assert.equal(await api.healthz(), undefined);
    env.setFetch(async () => textResponse("   ", 200, { "Content-Type": "application/json" }));
    assert.equal(await api.healthz(), undefined);
    env.setFetch(async () => textResponse("<html>hi</html>", 200, { "Content-Type": "text/html" }));
    await assert.rejects(
      () => api.healthz(),
      (err) => err instanceof ApiError && err.errorCode === "invalid_content_type",
    );
    env.setFetch(async () => textResponse("{broken", 200, { "Content-Type": "application/json" }));
    await assert.rejects(
      () => api.healthz(),
      (err) => err instanceof ApiError && err.errorCode === "invalid_json",
    );

    // 429 with Retry-After, non-JSON 500, and 401 with unauth callback
    env.setFetch(async () => jsonResponse({ error_code: "rate_limited", message: "Slow down" }, 429, { "Retry-After": "12" }));
    await assert.rejects(
      () => api.snapshot(),
      (err) => err instanceof ApiError && err.retryAfterSec === 12 && err.errorCode === "rate_limited",
    );
    env.setFetch(async () => textResponse("boom", 500, { "Retry-After": "abc" }));
    await assert.rejects(
      () => api.snapshot(),
      (err) => err instanceof ApiError && err.retryAfterSec === null && err.errorCode === "http_500",
    );
    env.setFetch(async () => jsonResponse({}, 401));
    await assert.rejects(() => api.snapshot(), ApiError);
    assert.equal(unauthCalls, 2);

    // Unauthenticated status clears csrf
    env.setFetch(async () => jsonResponse({ authenticated: false, role: null, auth_mode: "token", tls_enabled: false }));
    await api.authStatus();
    assert.equal(api.getCsrfToken(), null);

    // Logout clears csrf even on failure
    api.setCsrfToken("abc");
    env.setFetch(async () => jsonResponse({ ok: true }));
    await api.logout();
    assert.equal(api.getCsrfToken(), null);
  });

  it("manages TelemetryStream SSE lifecycle, backoff, pause, resume, and malformed frames", async () => {
    const statuses = [];
    const snaps = [];
    const alerts = [];
    let heartbeats = 0;
    let disconnects = 0;
    const stream = new TelemetryStream(
      {
        onSnapshot: (s) => snaps.push(s),
        onAlert: (a) => alerts.push(a),
        onStatus: (st, att) => statuses.push([st, att]),
        onHeartbeat: () => { heartbeats += 1; },
        onDisconnectCheck: () => { disconnects += 1; },
      },
      10,
      40,
    );

    // resume while stopped calls start()
    stream.resume();
    assert.equal(env.eventSources.length, 1);
    const es1 = env.eventSources[0];
    es1.emitOpen();
    es1.emit("snapshot", makeSnapshot());
    es1.emit("snapshot", "{bad");
    es1.emit("alert", makeAlert());
    es1.emit("alert", "{bad");
    es1.emit("heartbeat", "{}");
    assert.equal(snaps.length, 1);
    assert.equal(alerts.length, 1);
    assert.equal(heartbeats, 1);

    // Error triggers exponential backoff reconnect
    es1.emitError();
    assert.equal(stream.getAttempt(), 1);
    assert.equal(disconnects, 1);
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(env.eventSources.length, 2);

    // Pause stops active source and ignores subsequent error
    stream.pause();
    assert.equal(stream.isPaused(), true);
    env.eventSources[1].emitError();
    stream.resume();
    assert.equal(stream.isPaused(), false);
    assert.equal(env.eventSources.length, 3);
    env.eventSources[2].emitError();
    stream.stop();
    assert.deepEqual(statuses[statuses.length - 1], ["offline", 0]);

    // onDisconnectCheck synchronously stopping stream prevents scheduling reconnect
    const countBefore = env.eventSources.length;
    let stopStream;
    stopStream = new TelemetryStream(
      {
        onSnapshot: () => {},
        onAlert: () => {},
        onStatus: () => {},
        onDisconnectCheck: () => stopStream.stop(),
      },
      10,
      40,
    );
    stopStream.start();
    env.eventSources[env.eventSources.length - 1].emitError();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(env.eventSources.length, countBefore + 1);

    // Missing EventSource fallback
    const origES = globalThis.EventSource;
    delete globalThis.EventSource;
    stream.start();
    assert.deepEqual(statuses[statuses.length - 1], ["offline", 0]);
    globalThis.EventSource = origES;
    await flush();
  });

  it("caps live ring buffers, resets session state, and scores fuzzy matches", () => {
    const state = createInitialState();
    state.healthz = { status: "ok", version: "1.2.0", edition: "rust", uptime_sec: 1 };
    const snap = makeSnapshot();
    pushSnapshotRings(state.rings, snap);
    // Duplicate timestamp ignored
    pushSnapshotRings(state.rings, snap);
    assert.equal(state.rings.timestamps.length, 1);

    for (let i = 1; i <= RING_MAX_POINTS + 5; i += 1) {
      const s = makeSnapshot({ captured_at_ms: snap.captured_at_ms + i * 1000 });
      if (i === 1) s.cpu.total_pct = NaN;
      pushSnapshotRings(state.rings, s);
    }
    assert.equal(state.rings.timestamps.length, RING_MAX_POINTS);
    assert.equal(state.rings.cores.get(0).length, 36);

    state.snapshot = snap;
    state.prefs.privacyMask = true;
    const maskers = createMaskers(state);
    assert.equal(maskers.mask("WORKSTATION-01 /Users/example/x"), "host-hidden ~/x");
    assert.equal(maskers.maskPath("/Users/example/x"), "~/x");
    const zb = bindChartZoom(state, "k");
    assert.equal(zb.initialZoom, null);
    zb.onZoomChange([1, 3]);
    assert.deepEqual(bindChartZoom(state, "k").initialZoom, [1, 3]);
    zb.onZoomChange(null);
    assert.equal(state.chartZooms.has("k"), false);

    state.prefs.theme = "contrast";
    resetSessionState(state);
    assert.equal(state.snapshot, null);
    assert.equal(state.prefs.theme, "contrast");
    assert.equal(state.healthz.edition, "rust");

    assert.equal(fuzzyScore("", "Overview"), 1);
    assert.equal(fuzzyScore("overview", "Overview"), 1000);
    assert.ok(fuzzyScore("view", "Overview") > 400);
    assert.ok(fuzzyScore("ovw", "Overview") > 0);
    assert.equal(fuzzyScore("zzz", "Overview"), 0);
    assert.ok(new FakeEvent("x").type === "x");
  });
});
