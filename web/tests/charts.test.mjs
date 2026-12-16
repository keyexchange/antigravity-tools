// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { FakeEvent, installHarness } from "./helpers/dom_harness.mjs";
import {
  animateNumber,
  getChartPalette,
  mountBarChart,
  mountDonutChart,
  mountDualRingGauge,
  mountHealthGauge,
  mountLineChart,
  mountSparkline,
  prepareCanvas,
  renderStackedRibbon,
  renderTreemap,
  toneColor,
  withAlpha,
} from "../dist/js/charts.js";
import { el } from "../dist/js/dom.js";

describe("charts engine", () => {
  let env;
  beforeEach(() => {
    env = installHarness({ cssVars: { "--accent": "#0284c7" } });
  });
  afterEach(() => {
    env.restore();
  });

  it("resolves palette, tone colors, alpha conversion, and canvas guards", () => {
    const pal = getChartPalette();
    assert.equal(pal.accent, "#0284c7");
    assert.equal(toneColor(pal, "good"), pal.good);
    assert.equal(toneColor(pal, "warn"), pal.warn);
    assert.equal(toneColor(pal, "crit"), pal.crit);
    assert.equal(toneColor(pal, "info"), pal.info);
    assert.equal(toneColor(pal, "neutral"), pal.neutral);

    assert.equal(withAlpha("#38bdf8", 0.5), "rgba(56, 189, 248, 0.500)");
    assert.equal(withAlpha("#fff", 0.25), "rgba(255, 255, 255, 0.250)");
    assert.equal(withAlpha("rgba(1,2,3,0.4)", 0.2), "rgba(1,2,3,0.4)");

    const origGCS = globalThis.getComputedStyle;
    globalThis.getComputedStyle = () => { throw new Error("fail"); };
    assert.equal(getChartPalette().accent, "#38bdf8");
    globalThis.getComputedStyle = origGCS;

    const c = el("canvas");
    c._rect = { left: 0, top: 0, width: 0, height: 0 };
    c.clientWidth = 0;
    c.clientHeight = 0;
    assert.equal(prepareCanvas(c), null);

    c.clientWidth = 200;
    c.clientHeight = 100;
    c._nullCtx = true;
    assert.equal(prepareCanvas(c), null);

    c._nullCtx = false;
    const prep = prepareCanvas(c);
    assert.equal(prep.w, 200);
    assert.equal(prep.h, 100);
    assert.equal(c.width, 400);
  });

  it("animates numbers with rAF easing, cancellation, and reduced-motion skip", () => {
    const seen = [];
    const cancel = animateNumber(0, 100, 200, (v) => seen.push(v));
    env.flushRaf(1000);
    env.flushRaf(1100);
    env.flushRaf(1300);
    assert.equal(seen[0], 0);
    assert.ok(seen[1] > 50 && seen[1] < 100);
    assert.equal(seen[seen.length - 1], 100);
    cancel();

    const cancelled = [];
    const stop = animateNumber(0, 50, 200, (v) => cancelled.push(v));
    stop();
    env.flushRaf(2000);
    assert.equal(cancelled.length, 0);

    const skipped = [];
    animateNumber(0, 80, 200, (v) => skipped.push(v), true);
    assert.deepEqual(skipped, [80]);

    env.doc.hidden = true;
    const hidden = [];
    animateNumber(0, 40, 200, (v) => hidden.push(v));
    assert.deepEqual(hidden, [40]);
    env.doc.hidden = false;
  });

  it("renders line chart with monotone spline, thresholds, markers, hover, and drag zoom", () => {
    const host = el("div");
    // Empty chart
    const empty = mountLineChart(host, { series: [], formatY: (v) => String(v) });
    assert.ok(host.querySelector("canvas")._ctx.texts.includes("No data yet"));
    // Mouse move on empty is safe
    host.querySelector("canvas").dispatchEvent(new FakeEvent("mousemove", { clientX: 100, clientY: 50 }));
    empty.destroy();

    // Zero-dimension / tiny plot guard
    env.doc._defaultRect = { width: 40, height: 20 };
    const tiny = mountLineChart(host, { series: [{ label: "A", points: [1, 2] }], formatY: String });
    tiny.destroy();
    env.doc._defaultRect = { width: 480, height: 220 };

    // Single-point chart & constant-zero chart
    const single = mountLineChart(host, {
      series: [{ label: "A", points: [0] }],
      formatY: (v) => `${v}`,
    });
    single.update({
      series: [{ label: "A", points: [5] }],
      minY: 10,
      maxY: 10,
      formatY: (v) => `${v}`,
    });
    single.destroy();

    // Wide Y-axis labels expand padLeft; duplicate/colliding X labels deduplicated
    env.doc._defaultRect = { width: 220, height: 180 };
    const dupX = mountLineChart(host, {
      labels: ["10:31:05", "10:31:05", "10:31:06", "10:31:07"],
      series: [{ label: "W", points: [107, 213, 320, 427] }],
      formatY: (v) => `${Math.round(v)} MiB/s`,
    });
    const xTexts = host.querySelector("canvas")._ctx.texts.filter((t) => t.startsWith("10:31"));
    assert.equal(new Set(xTexts).size, xTexts.length);
    dupX.destroy();

    // Very narrow canvas after wide Y-label expansion triggers plotW guard
    env.doc._defaultRect = { width: 100, height: 120 };
    mountLineChart(host, {
      labels: ["a", "b"],
      series: [{ label: "W", points: [1, 2] }],
      formatY: () => "12345678901234567890 MiB/s",
    }).destroy();
    mountBarChart(host, {
      items: [{ label: "A", amount: 10 }],
      formatY: () => "12345678901234567890 MiB/s",
    }).destroy();
    env.doc._defaultRect = { width: 480, height: 220 };

    // Rich multi-series with null gaps, flat slope, steep slope, thresholds, and markers
    const ts = [0, 1, 2, 3, 4, 5, 6].map((i) => 1_765_800_000_000 + i * 60_000);
    const chart = mountLineChart(host, {
      timestamps: ts,
      series: [
        { label: "Write", points: [10, 10, 1000, 1001, 50, null, 20], fill: true },
        { label: "Read", points: [5, 8, 6, 12, 14, 16, 18], dashed: true, lineWidth: 2 },
      ],
      thresholds: [
        { level: 1200, label: "Warn", tone: "warn" },
        { level: 99999, label: "Offscreen", color: "#f43f5e" },
      ],
      markers: [
        { index: 2, color: "#f43f5e", label: "Spike" },
        { index: 5, color: "#f43f5e", label: "Null" },
        { index: 99, color: "#f43f5e" },
      ],
      formatY: (v) => `${Math.round(v)}`,
    });
    const canvas = host.querySelector("canvas");
    const tip = host.querySelector(".chart-tooltip");

    // Hover near marker & right edge (tooltip flip)
    canvas.dispatchEvent(new FakeEvent("mousemove", { clientX: 196, clientY: 80 }));
    assert.equal(tip.classList.contains("is-visible"), true);
    canvas.dispatchEvent(new FakeEvent("mousemove", { clientX: 440, clientY: 200 }));
    assert.equal(tip.classList.contains("is-visible"), true);

    // Right-click ignored
    canvas.dispatchEvent(new FakeEvent("mousedown", { button: 2, clientX: 100 }));
    // Short drag ignored
    canvas.dispatchEvent(new FakeEvent("mousedown", { button: 0, clientX: 100 }));
    canvas.dispatchEvent(new FakeEvent("mouseup", { clientX: 103 }));
    assert.equal(chart.getZoomRange(), null);

    // Full drag zoom + active attribute + onZoomChange
    const zoomEvents = [];
    const zHost = el("div");
    const zChart = mountLineChart(zHost, {
      labels: ["0", "1", "2", "3", "4"],
      series: [{ label: "Z", points: [1, 2, 3, 4, 5] }],
      initialZoom: [0, 4],
      onZoomChange: (r) => zoomEvents.push(r),
      formatY: String,
    });
    const zCanvas = zHost.querySelector("canvas");
    zCanvas.dispatchEvent(new FakeEvent("mousedown", { button: 0, clientX: 100 }));
    assert.equal(zHost.getAttribute("data-chart-active"), "true");
    zCanvas.dispatchEvent(new FakeEvent("mouseup", { clientX: 320 }));
    assert.equal(zHost.getAttribute("data-chart-active"), null);
    assert.ok(zoomEvents.length === 1 && zoomEvents[0] !== null);
    zChart.resetZoom();
    assert.equal(zoomEvents[zoomEvents.length - 1], null);
    zChart.destroy();

    // Full drag zoom
    canvas.dispatchEvent(new FakeEvent("mousedown", { button: 0, clientX: 100 }));
    canvas.dispatchEvent(new FakeEvent("mousemove", { clientX: 300, clientY: 90 }));
    canvas.dispatchEvent(new FakeEvent("mouseup", { clientX: 300 }));
    assert.ok(chart.getZoomRange() !== null);
    assert.equal(host.querySelector(".chart-zoom-btn").classList.contains("is-visible"), true);

    // Double-click resets zoom
    canvas.dispatchEvent(new FakeEvent("dblclick"));
    assert.equal(chart.getZoomRange(), null);

    // Zoom then shrink dataset resets zoom automatically
    canvas.dispatchEvent(new FakeEvent("mousedown", { button: 0, clientX: 100 }));
    canvas.dispatchEvent(new FakeEvent("mouseup", { clientX: 420 }));
    assert.ok(chart.getZoomRange() !== null);
    chart.update({
      labels: ["a", "b"],
      formatX: (i) => `t${i}`,
      series: [{ label: "S", points: [1, 2] }],
      smooth: false,
      zoomable: false,
      formatY: (v) => String(v),
    });
    assert.equal(chart.getZoomRange(), null);
    canvas.dispatchEvent(new FakeEvent("mousedown", { button: 0, clientX: 100 }));
    canvas.dispatchEvent(new FakeEvent("mouseup", { clientX: 300 }));
    canvas.dispatchEvent(new FakeEvent("mouseleave"));
    assert.equal(tip.classList.contains("is-visible"), false);

    // Trigger ResizeObserver
    env.resizeObservers[env.resizeObservers.length - 1].trigger();
    chart.destroy();
  });

  it("renders sparkline, health gauge, dual-ring gauge, donut, bar chart, ribbon, and treemap", () => {
    const host = el("div");

    // Sparklines (empty, single, multi, flat, without ResizeObserver)
    const origRO = globalThis.ResizeObserver;
    delete globalThis.ResizeObserver;
    mountSparkline(host, []).destroy();
    globalThis.ResizeObserver = origRO;
    mountSparkline(host, [5], { tone: "good", minY: 5, maxY: 5 }).destroy();
    mountSparkline(host, [1, 4, 2, 8], { color: "#2dd4bf" }).destroy();

    // Health gauge (uses translate + rotate, animates, and respects tiny radius guard)
    const hg = mountHealthGauge(host, { score: 88, fromScore: 50, gradeLabel: "Healthy", subtitle: "0 factors", tone: "good" });
    env.flushRaf(100);
    env.flushRaf(600);
    const hgOps = host.querySelector("canvas")._ctx.ops.map((o) => o[0]);
    assert.ok(hgOps.includes("rotate"));
    assert.ok(host.querySelector("canvas")._ctx.texts.includes("88"));
    hg.destroy();

    env.doc._defaultRect = { width: 20, height: 20 };
    mountHealthGauge(host, { score: 50, gradeLabel: "Degraded", subtitle: "", tone: "warn", animate: false }).destroy();
    mountDualRingGauge(host, { outerPct: 20, outerLabel: "O", outerTone: "good", innerPct: 10, innerLabel: "I", innerTone: "info", centerPrimary: "20%", centerSecondary: "used" }).destroy();
    mountDonutChart(host, { slices: [{ label: "A", amount: 1 }], formatVal: String, centerLabel: "X" }).destroy();
    mountBarChart(host, { items: [{ label: "A", amount: 1 }], formatY: String }).destroy();
    env.doc._defaultRect = { width: 220, height: 220 };

    // Dual-ring gauge with null inner
    const dr = mountDualRingGauge(host, { outerPct: 25, outerLabel: "O", outerTone: "warn", innerPct: null, innerLabel: "I", innerTone: "info", centerPrimary: "25%", centerSecondary: "used" });
    assert.ok(host.querySelector("canvas")._ctx.texts.includes("25%"));
    dr.destroy();

    // Donut empty + hover
    const de = mountDonutChart(host, { slices: [], formatVal: String, centerLabel: "Total" });
    host.querySelector("canvas").dispatchEvent(new FakeEvent("mousemove", { clientX: 110, clientY: 110 }));
    de.destroy();

    const dn = mountDonutChart(host, {
      slices: [
        { label: "A", amount: 60 },
        { label: "B", amount: 40 },
        { label: "Zero", amount: 0 },
      ],
      formatVal: (v) => `${v} B`,
      centerLabel: "Physical",
    });
    const dc = host.querySelector("canvas");
    // Hit ring on right side (slice A) and upper-left (angle < -PI/2 -> slice B) and center (miss)
    dc.dispatchEvent(new FakeEvent("mousemove", { clientX: 190, clientY: 110 }));
    assert.equal(host.querySelector(".chart-tooltip").classList.contains("is-visible"), true);
    dc.dispatchEvent(new FakeEvent("mousemove", { clientX: 45, clientY: 60 }));
    dc.dispatchEvent(new FakeEvent("mousemove", { clientX: 110, clientY: 110 }));
    assert.equal(host.querySelector(".chart-tooltip").classList.contains("is-visible"), false);
    dc.dispatchEvent(new FakeEvent("mouseleave"));
    dn.destroy();

    // Bar chart empty + grouped + hover
    env.doc._defaultRect = { width: 480, height: 220 };
    const be = mountBarChart(host, { items: [], formatY: String });
    be.destroy();
    const bc = mountBarChart(host, {
      items: [
        { label: "Very Long Label Name Here", amount: 100, secondary: 50, note: "2x" },
        { label: "Short", amount: 0 },
      ],
      primaryLabel: "Phys",
      secondaryLabel: "Log",
      showValues: true,
      formatY: (v) => `${Math.round(v)}`,
    });
    const bCanvas = host.querySelector("canvas");
    bCanvas.dispatchEvent(new FakeEvent("mousemove", { clientX: 120, clientY: 100 }));
    assert.equal(host.querySelector(".chart-tooltip").classList.contains("is-visible"), true);
    bCanvas.dispatchEvent(new FakeEvent("mousemove", { clientX: 10, clientY: 100 }));
    assert.equal(host.querySelector(".chart-tooltip").classList.contains("is-visible"), false);
    bCanvas.dispatchEvent(new FakeEvent("mouseleave"));
    bc.destroy();

    // Zero-max bar chart
    mountBarChart(host, { items: [{ label: "Z", amount: 0 }], formatY: String }).destroy();

    // Ribbon & treemap
    const rib = renderStackedRibbon([
      { label: "A", amount: 80, color: "#38bdf8", formatted: "80" },
      { label: "Tiny", amount: 0, color: "#94a3b8", formatted: "0" },
    ]);
    assert.equal(rib.querySelectorAll(".ribbon-seg").length, 1);
    const ribZero = renderStackedRibbon([{ label: "A", amount: 0, color: "#38bdf8", formatted: "0" }]);
    assert.equal(ribZero.querySelectorAll(".ribbon-seg").length, 0);

    const tm = renderTreemap([
      { label: "p1", amount: 100, formatted: "100", sub: "s", color: "#38bdf8" },
      { label: "p2", amount: 0, formatted: "0", sub: "s", color: "#2dd4bf" },
    ]);
    assert.equal(tm.querySelectorAll(".treemap-cell").length, 2);
    const tmZero = renderTreemap([{ label: "p", amount: 0, formatted: "0", sub: "s", color: "#38bdf8" }]);
    assert.equal(tmZero.querySelectorAll(".treemap-cell").length, 1);
  });
});
