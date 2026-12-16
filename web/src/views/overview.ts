// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 1: Overview — adverse-first banner, health gauge, KPIs, I/O timeline,
// top writers/memory, self-write budget, and quick safety checklist.

import { getChartPalette, mountHealthGauge, mountLineChart, mountSparkline } from "../charts.js";
import { el } from "../dom.js";
import {
  categoryLabel,
  fmtBps,
  fmtBytes,
  fmtNum,
  fmtPct,
  fmtRatio,
  gradeLabel,
  plural,
  titleCase,
} from "../format.js";
import { icon } from "../icons.js";
import { openHealthBreakdownModal } from "../modals.js";
import {
  applyTone,
  toneForGrade,
  toneForPressure,
  toneForSeverity,
  toneHigherIsBetter,
  toneLowerIsBetter,
} from "../polarity.js";
import { bindChartZoom, type ViewContext } from "../state.js";
import type { AgySubTab, HistoryPoint, ProcessItem, Snapshot, Tone, ViewId } from "../types.js";
import { card, emptyState, kpiCard, kvGrid, loadingState, meter, pill } from "../ui.js";

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

function buildAdverseBanner(ctx: ViewContext, snap: Snapshot): HTMLElement | null {
  const issues: string[] = [];
  let isCrit = false;
  let targetView: ViewId = "alerts";
  let targetTab: AgySubTab | undefined;
  let actionText = "Review alerts";

  if (snap.ssd.available && snap.ssd.smart.critical_warning !== 0) {
    isCrit = true;
    issues.push(`NVMe critical warning active (0x${snap.ssd.smart.critical_warning.toString(16).padStart(2, "0")})`);
    targetView = "ssd";
    actionText = "Inspect SSD";
  }
  if (snap.agy_summary.vulnerable_live_daemon_count > 0) {
    isCrit = true;
    issues.push(`${plural(snap.agy_summary.vulnerable_live_daemon_count, "vulnerable daemon")} still running in memory`);
    targetView = "antigravity";
    targetTab = "versions";
    actionText = "Inspect daemons";
  }
  if (snap.agy_summary.truncation_events > 0) {
    isCrit = true;
    issues.push(`${plural(snap.agy_summary.truncation_events, "task log truncation event")} detected`);
    targetView = "antigravity";
    targetTab = "logs";
    actionText = "Inspect task logs";
  }
  if (snap.alerts_summary.critical_open > 0) {
    isCrit = true;
    const n = snap.alerts_summary.critical_open;
    issues.push(`${n} critical open ${n === 1 ? "alert" : "alerts"}`);
  }
  if (snap.alerts_summary.warning_open > 0) {
    const n = snap.alerts_summary.warning_open;
    issues.push(`${n} warning ${n === 1 ? "alert" : "alerts"} open`);
  }
  if (issues.length === 0) return null;

  const tone: Tone = isCrit ? "crit" : "warn";
  const topTitle = snap.alerts_summary.top_open[0]?.title;
  const banner = el(
    "div",
    { cls: "adverse-banner", attrs: { role: isCrit ? "alert" : "status" } },
    el(
      "div",
      { cls: "adverse-banner-body" },
      el("span", { cls: "adverse-banner-icon" }, icon(isCrit ? "crit" : "warn", "icon-lg")),
      el(
        "div",
        { cls: "grow" },
        el("div", { cls: "adverse-banner-title", text: issues.join(" · ") }),
        el("div", {
          cls: "adverse-banner-text",
          text: topTitle ? `Latest: ${ctx.mask(topTitle)}` : "Check the affected section before starting heavy workloads.",
        }),
      ),
    ),
    el(
      "div",
      { cls: "row-wrap" },
      el("button", {
        cls: isCrit ? "btn btn-sm btn-danger" : "btn btn-sm btn-warn",
        text: actionText,
        attrs: { type: "button" },
        on: { click: () => ctx.navigate(targetView, targetTab) },
      }),
      targetView !== "alerts" && snap.alerts_summary.open_count > 0
        ? el("button", {
            cls: "btn btn-sm",
            text: `All alerts (${snap.alerts_summary.open_count})`,
            attrs: { type: "button" },
            on: { click: () => ctx.navigate("alerts") },
          })
        : null,
    ),
  );
  applyTone(banner, tone);
  return banner;
}

function swapoutRateFromHistory(points: readonly HistoryPoint[], tier: string): number[] {
  const defaultSec = tier === "1d" ? 86400 : tier === "1h" ? 3600 : tier === "1m" ? 60 : 2;
  return points.map((pt, idx) => {
    const dtSec = idx > 0 ? Math.max(1, (pt.ts_ms - points[idx - 1].ts_ms) / 1000) : defaultSec;
    return pt.swapout_delta_bytes / dtSec;
  });
}

function renderRankList(
  ctx: ViewContext,
  items: readonly ProcessItem[],
  mode: "write" | "memory",
): HTMLElement {
  if (items.length === 0) {
    return emptyState("No data yet", "Waiting for process telemetry.", "processes");
  }
  const top = items.slice(0, 6);
  const maxVal = Math.max(
    1,
    ...top.map((p) => (mode === "write" ? (p.io_available ? p.phys_written_bytes : 0) : p.footprint_bytes)),
  );
  const list = el("div", { cls: "rank-list" });
  for (const p of top) {
    const amount = mode === "write" ? (p.io_available ? p.phys_written_bytes : 0) : p.footprint_bytes;
    const share = (amount / maxVal) * 100;
    const tone: Tone =
      mode === "write"
        ? p.io_available
          ? toneLowerIsBetter(p.write_bps / MIB, 25, 100)
          : "neutral"
        : toneLowerIsBetter(p.footprint_bytes / GIB, 8, 24);
    const rightText =
      mode === "write"
        ? p.io_available
          ? `${fmtBytes(p.phys_written_bytes)} · ${fmtBps(p.write_bps)}`
          : "—"
        : `${fmtBytes(p.footprint_bytes)} · ${fmtPct(p.cpu_pct)} CPU`;
    list.appendChild(
      el(
        "button",
        {
          cls: "rank-row",
          attrs: { type: "button" },
          on: { click: () => ctx.openProcess(p.pid) },
        },
        el(
          "div",
          { cls: "rank-row-top" },
          el(
            "span",
            { cls: "row grow", styles: { "min-width": "0" } },
            el("span", { cls: "rank-name", text: p.name }),
            el("span", { cls: "rank-meta", text: `#${p.pid} · ${categoryLabel(p.category)}` }),
          ),
          el("span", { cls: "mono small", text: rightText }),
        ),
        meter(share, p.category === "antigravity" && tone === "good" ? "info" : tone, { size: "sm" }),
      ),
    );
  }
  return list;
}

export function renderOverview(container: HTMLElement, ctx: ViewContext): void {
  const snap = ctx.state.snapshot;
  if (!snap) {
    container.appendChild(card({ title: "Overview" }, loadingState("Loading live snapshot...")));
    return;
  }

  const pal = getChartPalette();
  const rings = ctx.state.rings;

  // 1. Adverse-first banner
  const banner = buildAdverseBanner(ctx, snap);
  if (banner) container.appendChild(banner);

  // 2. Hero Health Score + 4 KPI cards
  const healthTone = toneForGrade(snap.health.grade);
  const gaugeHost = el("div", { cls: "gauge-wrap" });
  const sortedFactors = [...snap.health.factors].sort((a, b) => Math.abs(b.penalty) - Math.abs(a.penalty));
  const extraFactors = sortedFactors.length - 3;
  const factorChips =
    sortedFactors.length === 0
      ? el("div", { cls: "xsmall muted", text: "No active penalties. Click for scoring rules." })
      : el(
          "div",
          { cls: "chip-row" },
          ...sortedFactors.slice(0, 3).map((f) =>
            pill(`${f.label} -${Math.abs(f.penalty)}`, toneForSeverity(f.severity), { small: true }),
          ),
          extraFactors > 0 ? pill(`+${extraFactors} more`, "neutral", { small: true }) : null,
        );

  const healthCard = card(
    {
      title: "Host health score",
      subtitle: "Click to inspect penalty breakdown",
      iconName: "shield",
      onClick: () => openHealthBreakdownModal(snap.health, ctx.mask),
      actions: [
        pill(gradeLabel(snap.health.grade), healthTone, {
          small: true,
          bind: "health.score",
          bindColor: "pass_rate",
        }),
      ],
    },
    gaugeHost,
    factorChips,
  );

  const ssdSpark = el("div", { cls: "sparkline-wrap" });
  const memSpark = el("div", { cls: "sparkline-wrap" });
  const cpuSpark = el("div", { cls: "sparkline-wrap" });
  const agySpark = el("div", { cls: "sparkline-wrap" });

  const wearPct = snap.ssd.smart.percentage_used;
  const writeMibs = snap.ssd.io.write_bps / MIB;
  const ssdTone =
    toneLowerIsBetter(writeMibs, 50, 200) === "crit" || toneLowerIsBetter(wearPct, 20, 80) === "crit"
      ? "crit"
      : toneLowerIsBetter(writeMibs, 50, 200) === "warn" || toneLowerIsBetter(wearPct, 20, 80) === "warn"
        ? "warn"
        : snap.ssd.available
          ? "good"
          : "neutral";

  const memTone =
    toneForPressure(snap.memory.pressure_level) === "crit" || snap.memory.combined_ratio_pct >= 200
      ? "crit"
      : toneForPressure(snap.memory.pressure_level) === "warn" || snap.memory.combined_ratio_pct >= 125
        ? "warn"
        : "good";

  const cpuTone = toneLowerIsBetter(snap.cpu.total_pct, 75, 90);
  const agyScanned = snap.agy_summary.last_scan_ms !== null;
  const agyTone: Tone = !agyScanned
    ? "neutral"
    : snap.agy_summary.vulnerable_live_daemon_count > 0 || snap.agy_summary.critical_log_count > 0
      ? "crit"
      : snap.agy_summary.stale_daemon_count > 0 || snap.agy_summary.oversized_log_count > 0
        ? "warn"
        : "info";

  const kpiGrid = el(
    "div",
    { cls: "grid-2" },
    kpiCard({
      label: "SSD wear & write rate",
      readout: fmtBps(snap.ssd.io.write_bps),
      bindKey: "ssd.io.write_bps",
      bindColor: "lower_is_better",
      tone: ssdTone,
      badgeText: wearPct !== null ? `${wearPct}% wear` : "No SMART",
      subLeft: `Read ${fmtBps(snap.ssd.io.read_bps)}`,
      subRight: snap.ssd.endurance.tbw_written !== null ? `${snap.ssd.endurance.tbw_written.toFixed(1)} TB written` : "—",
      iconName: "ssd",
      sparkHost: ssdSpark,
      onClick: () => ctx.navigate("ssd"),
    }),
    kpiCard({
      label: "Memory & swap",
      readout: fmtPct(snap.memory.used_pct),
      bindKey: "memory.used_pct",
      bindColor: "lower_is_better",
      tone: memTone,
      badgeText: titleCase(snap.memory.pressure_label || "normal"),
      subLeft: `${fmtBytes(snap.memory.used_bytes)} / ${fmtBytes(snap.memory.total_bytes)}`,
      subRight: `Swap ${fmtBytes(snap.memory.swap_used_bytes)}`,
      iconName: "memory",
      sparkHost: memSpark,
      onClick: () => ctx.navigate("memory"),
    }),
    kpiCard({
      label: "CPU & load",
      readout: fmtPct(snap.cpu.total_pct),
      bindKey: "cpu.total_pct",
      bindColor: "lower_is_better",
      tone: cpuTone,
      badgeText: `${snap.cpu.logical_cores} cores`,
      subLeft: `User ${fmtPct(snap.cpu.user_pct, 0)} · Sys ${fmtPct(snap.cpu.system_pct, 0)}`,
      subRight: `Load ${snap.cpu.load_1m.toFixed(2)}`,
      iconName: "cpu",
      sparkHost: cpuSpark,
      onClick: () => ctx.navigate("cpu"),
    }),
    kpiCard({
      label: "Antigravity footprint",
      readout: fmtBytes(snap.processes_summary.agy_footprint_bytes),
      bindKey: "processes_summary.agy_footprint_bytes",
      bindColor: "lower_is_better",
      tone: agyTone,
      badgeText: agyScanned ? `${snap.agy_summary.live_daemon_count} live` : "Pending",
      subLeft: `${snap.processes_summary.agy_process_count} procs · ${fmtBps(snap.processes_summary.agy_write_bps)}`,
      subRight: agyScanned ? `${snap.agy_summary.vulnerable_live_daemon_count} vuln` : "Pending",
      iconName: "antigravity",
      sparkHost: agySpark,
      onClick: () => ctx.navigate("antigravity"),
    }),
  );

  container.appendChild(el("div", { cls: "grid-hero" }, healthCard, kpiGrid));

  // 3. Live Multi-Series I/O Timeline
  const hist = ctx.state.history;
  const useHist = Boolean(hist && hist.points.length >= 2);
  const ioTimestamps = useHist ? hist!.points.map((p) => p.ts_ms) : rings.timestamps;
  const readSeries = useHist ? hist!.points.map((p) => p.disk_read_max_bps) : rings.readBps;
  const writeSeries = useHist ? hist!.points.map((p) => p.disk_write_max_bps) : rings.writeBps;
  const swapSeries = useHist ? swapoutRateFromHistory(hist!.points, hist!.tier) : rings.swapoutBps;

  const ioBox = el("div", { cls: "chart-box is-lg" });
  const ioLegend = el(
    "div",
    { cls: "legend" },
    ...[
      ["Disk write", pal.warn],
      ["Disk read", pal.accent],
      ["Swap-out", pal.crit],
    ].map(([lbl, col]) =>
      el(
        "span",
        { cls: "legend-item" },
        el("span", { cls: "legend-swatch", styles: { "background-color": col } }),
        lbl,
      ),
    ),
  );

  container.appendChild(
    card(
      {
        title: "Disk & swap I/O timeline",
        subtitle: "Drag across the chart to zoom into a range; double-click to reset.",
        iconName: "activity",
        actions: [
          ioLegend,
          pill(useHist ? `Tier: ${hist!.tier}` : "Live ring", "neutral", { small: true }),
        ],
      },
      ioBox,
    ),
  );

  // 4. Top Disk Writers & Top Memory Consumers
  container.appendChild(
    el(
      "div",
      { cls: "grid-2" },
      card(
        {
          title: "Top disk writers",
          subtitle: "Cumulative physical writes and live rate. Click any row to inspect.",
          iconName: "ssd",
          actions: [
            el("button", {
              cls: "btn btn-xs btn-ghost",
              text: "All processes",
              attrs: { type: "button" },
              on: { click: () => ctx.navigate("processes") },
            }),
          ],
        },
        renderRankList(ctx, snap.top_writers, "write"),
      ),
      card(
        {
          title: "Top memory consumers",
          subtitle: "Ranked by physical footprint (excludes uncommitted virtual space).",
          iconName: "memory",
          actions: [
            el("button", {
              cls: "btn btn-xs btn-ghost",
              text: "Memory view",
              attrs: { type: "button" },
              on: { click: () => ctx.navigate("memory") },
            }),
          ],
        },
        renderRankList(ctx, snap.top_memory, "memory"),
      ),
    ),
  );

  // 5. Self-Write Budget & Quick Safety Checklist
  const sb = snap.self_budget;
  const budgetTone: Tone = sb.memory_only
    ? "info"
    : sb.throttled
      ? "crit"
      : toneLowerIsBetter(sb.used_pct, 70, 95);

  const budgetCard = card(
    {
      title: "Self-write budget",
      subtitle: "First, do no harm — tracks this monitor's own SSD writes today.",
      iconName: "database",
      actions: [
        pill(
          sb.memory_only ? "Memory only" : sb.throttled ? "Throttled" : fmtPct(sb.used_pct, 1),
          budgetTone,
          { small: true, bind: "self_budget.used_pct", bindColor: "lower_is_better" },
        ),
      ],
    },
    el(
      "div",
      { cls: "row-between small" },
      el("span", { cls: "mono", text: `${fmtBytes(sb.physical_bytes_today)} / ${fmtBytes(sb.budget_bytes)}` }),
      el("span", { cls: "muted", text: `UTC ${sb.day_utc}` }),
    ),
    meter(sb.used_pct, budgetTone, { markers: [{ at: 70, label: "70% watch" }, { at: 95, crit: true, label: "95% cap" }] }),
    kvGrid([
      { key: "Logical today", val: fmtBytes(sb.logical_bytes_today), mono: true },
      { key: "DB / WAL", val: `${fmtBytes(sb.db_bytes)} / ${fmtBytes(sb.wal_bytes)}`, mono: true },
      { key: "Flushes today", val: fmtNum(sb.flush_count_today), mono: true },
      { key: "RAM ring", val: `${sb.ring_len} / ${sb.ring_capacity}`, mono: true },
    ]),
  );

  const primaryVol = snap.volumes.find((v) => v.is_primary_data) ?? snap.volumes[0];
  const freePct = primaryVol ? primaryVol.free_pct : null;
  const agy = snap.agy_summary;
  const av = ctx.state.auditVerify;

  const checks: Array<{ label: string; detail: string; badge: string; tone: Tone; view: ViewId; tab?: AgySubTab }> = [
    {
      label: "Installed versions",
      detail: agy.last_scan_ms ? plural(agy.vulnerable_install_count, "vulnerable component") : "Scan pending",
      badge: !agy.last_scan_ms ? "Pending" : agy.vulnerable_install_count > 0 ? "Update" : "Patched",
      tone: !agy.last_scan_ms ? "neutral" : agy.vulnerable_install_count > 0 ? "warn" : "good",
      view: "antigravity",
      tab: "versions",
    },
    {
      label: "In-memory daemons",
      detail: agy.last_scan_ms ? `${agy.live_daemon_count} live · ${agy.stale_daemon_count} stale · ${agy.vulnerable_live_daemon_count} vulnerable` : "Scan pending",
      badge: !agy.last_scan_ms ? "Pending" : agy.vulnerable_live_daemon_count > 0 ? "Vulnerable" : agy.stale_daemon_count > 0 ? "Stale" : "Clean",
      tone: !agy.last_scan_ms ? "neutral" : agy.vulnerable_live_daemon_count > 0 ? "crit" : agy.stale_daemon_count > 0 ? "warn" : "good",
      view: "antigravity",
      tab: "versions",
    },
    {
      label: "Background task logs",
      detail: agy.last_scan_ms ? `${agy.task_log_count} files · ${fmtBytes(agy.task_log_bytes)} · ${agy.oversized_log_count} oversized` : "Scan pending",
      badge: !agy.last_scan_ms ? "Pending" : agy.critical_log_count > 0 || agy.truncation_events > 0 ? "Action" : agy.oversized_log_count > 0 ? "Watch" : "Clean",
      tone: !agy.last_scan_ms ? "neutral" : agy.critical_log_count > 0 || agy.truncation_events > 0 ? "crit" : agy.oversized_log_count > 0 ? "warn" : "good",
      view: "antigravity",
      tab: "logs",
    },
    {
      label: "SQLite & WAL health",
      detail: agy.last_scan_ms ? `${agy.sqlite_db_count} DBs · ${agy.sqlite_32k_count} at 32 KiB · max WAL ${fmtRatio(agy.max_wal_ratio)}` : "Scan pending",
      badge: !agy.last_scan_ms ? "Pending" : agy.max_wal_ratio >= 50 ? "High WAL" : agy.sqlite_32k_count > 0 ? "32 KiB" : "Normal",
      tone: !agy.last_scan_ms ? "neutral" : agy.max_wal_ratio >= 50 ? "warn" : agy.sqlite_32k_count > 0 ? "info" : "good",
      view: "antigravity",
      tab: "sqlite",
    },
    {
      label: "Primary disk free space",
      detail: primaryVol ? `${fmtBytes(primaryVol.free_bytes)} free on ${ctx.maskPath(primaryVol.mount_point)}` : "No volume reported",
      badge: freePct !== null ? `${fmtPct(freePct, 0)} free` : "—",
      tone: toneHigherIsBetter(freePct, 20, 10),
      view: "ssd",
    },
    {
      label: "Audit hash chain",
      detail: av ? `${fmtNum(av.checked_entries)} entries verified` : "Click to verify SHA-256 ledger",
      badge: !av ? "Unchecked" : av.valid ? "Valid" : "Broken",
      tone: !av ? "neutral" : av.valid ? "good" : "crit",
      view: "alerts",
    },
  ];

  const checklistCard = card(
    {
      title: "Quick safety checklist",
      subtitle: "Key SSD-wear and daemon hygiene checks.",
      iconName: "guardrails",
    },
    el(
      "div",
      { cls: "checklist" },
      ...checks.map((ch) =>
        el(
          "button",
          {
            cls: "check-row",
            attrs: { type: "button" },
            on: { click: () => ctx.navigate(ch.view, ch.tab) },
          },
          el(
            "div",
            { cls: "grow" },
            el("div", { cls: "small", styles: { "font-weight": "600" }, text: ch.label }),
            el("div", { cls: "xsmall muted", text: ch.detail }),
          ),
          pill(ch.badge, ch.tone, { small: true }),
        ),
      ),
    ),
  );

  container.appendChild(el("div", { cls: "grid-2" }, budgetCard, checklistCard));

  // Mount charts after DOM attachment and register cleanup handles
  ctx.registerCleanup(
    mountHealthGauge(gaugeHost, {
      score: snap.health.score,
      gradeLabel: gradeLabel(snap.health.grade),
      subtitle: plural(snap.health.factors.length, "active factor"),
      tone: healthTone,
      animate: ctx.state.streamStatus !== "paused",
    }),
  );
  ctx.registerCleanup(mountSparkline(ssdSpark, rings.writeBps, { tone: ssdTone }));
  ctx.registerCleanup(mountSparkline(memSpark, rings.memPct, { tone: memTone, minY: 0, maxY: 100 }));
  ctx.registerCleanup(mountSparkline(cpuSpark, rings.cpuPct, { tone: cpuTone, minY: 0, maxY: 100 }));
  ctx.registerCleanup(mountSparkline(agySpark, rings.agyFootprint, { tone: agyTone }));
  ctx.registerCleanup(
    mountLineChart(ioBox, {
      timestamps: ioTimestamps,
      series: [
        { label: "Write", color: pal.warn, points: writeSeries, fill: true },
        { label: "Read", color: pal.accent, points: readSeries, fill: true },
        { label: "Swap-out", color: pal.crit, points: swapSeries, dashed: true },
      ],
      thresholds: [
        { level: 50 * MIB, label: "Warn 50 MiB/s", tone: "warn" },
        { level: 200 * MIB, label: "Crit 200 MiB/s", tone: "crit" },
      ],
      formatY: (v) => fmtBps(v),
      ...bindChartZoom(ctx.state, "overview:io"),
      ariaLabel: "Disk read, disk write, and swap-out rate timeline",
    }),
  );
}
