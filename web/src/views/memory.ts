// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 4: Memory & Swap — combined RAM+swap gauge, unified memory ribbon,
// swap-induced NAND wear, leak velocity table, terms guide, and timeline.

import { getChartPalette, mountDualRingGauge, mountLineChart, renderStackedRibbon } from "../charts.js";
import { el } from "../dom.js";
import { fmtBps, fmtBytes, fmtNum, fmtPct, fmtRatio, fmtSigned, titleCase } from "../format.js";
import { openMemoryGuideModal } from "../modals.js";
import { toneForPressure, toneLowerIsBetter } from "../polarity.js";
import { bindChartZoom, type ViewContext } from "../state.js";
import { card, emptyState, kvGrid, loadingState, meter, pill } from "../ui.js";

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

export function renderMemory(container: HTMLElement, ctx: ViewContext): void {
  const snap = ctx.state.snapshot;
  if (!snap) {
    container.appendChild(card({ title: "Memory & swap" }, loadingState("Loading memory telemetry...")));
    return;
  }

  const m = snap.memory;
  const pal = getChartPalette();
  const combTone = toneLowerIsBetter(m.combined_ratio_pct, 125, 200);
  const pressTone = toneForPressure(m.pressure_level);
  const swapTone = toneLowerIsBetter(m.swap_used_bytes / GIB, 4, 16);
  const swapoutTone = toneLowerIsBetter(m.swapout_bps / MIB, 10, 50);

  const gaugeHost = el("div", { cls: "gauge-wrap" });

  const combinedCard = card(
    {
      title: "Combined RAM + swap",
      subtitle: "Flags 125% (warning) and 200% (critical) of physical RAM.",
      iconName: "memory",
      actions: [
        pill(`Pressure: ${titleCase(m.pressure_label)}`, pressTone, { small: true }),
      ],
    },
    gaugeHost,
    meter(m.combined_ratio_pct, combTone, {
      maxPct: 220,
      markers: [
        { at: 100, label: "100% physical RAM" },
        { at: 125, label: "125% warning" },
        { at: 200, crit: true, label: "200% critical" },
      ],
    }),
    el(
      "div",
      { cls: "row-between xsmall muted mono" },
      el("span", { text: `Combined ${fmtBytes(m.combined_used_bytes)}` }),
      el("span", { text: `Physical ${fmtBytes(m.total_bytes)}` }),
    ),
  );

  const ribbon = renderStackedRibbon(
    [
      { label: "Active", amount: m.active_bytes, color: pal.accent, formatted: fmtBytes(m.active_bytes) },
      { label: "Wired", amount: m.wired_bytes, color: pal.warn, formatted: fmtBytes(m.wired_bytes) },
      { label: "Compressed", amount: m.compressed_bytes, color: pal.series[4], formatted: fmtBytes(m.compressed_bytes) },
      { label: "Inactive", amount: m.inactive_bytes, color: pal.accent2, formatted: fmtBytes(m.inactive_bytes) },
      { label: "Purgeable", amount: m.purgeable_bytes, color: pal.series[5], formatted: fmtBytes(m.purgeable_bytes) },
      { label: "Free", amount: m.free_bytes, color: pal.idle, formatted: fmtBytes(m.free_bytes) },
    ],
    m.total_bytes > 0 ? m.total_bytes : undefined,
  );

  const unifiedCard = card(
    {
      title: "Unified memory breakdown",
      subtitle: `${fmtBytes(m.used_bytes)} used · ${fmtBytes(m.available_bytes)} available`,
      iconName: "layers",
      actions: [
        el("button", {
          cls: "btn btn-xs",
          text: "Terms guide",
          attrs: { type: "button" },
          on: { click: () => openMemoryGuideModal() },
        }),
      ],
    },
    ribbon,
    kvGrid(
      [
        { key: "Compressor ratio", val: fmtRatio(m.compressor_ratio, ":1"), mono: true },
        { key: "Compressor stored", val: fmtBytes(m.compressor_stored_bytes), mono: true },
        { key: "Anonymous", val: fmtBytes(m.anonymous_bytes), mono: true },
        { key: "File-backed", val: fmtBytes(m.file_backed_bytes), mono: true },
        { key: "Pressure free", val: fmtPct(m.pressure_free_pct), mono: true },
        { key: "Page size", val: fmtBytes(m.page_size_bytes, 0), mono: true },
      ],
      "kv-grid-3",
    ),
  );

  container.appendChild(el("div", { cls: "grid-hero" }, combinedCard, unifiedCard));

  // Swap-Induced NAND Wear & Leak Velocity
  const projectedSwapGbDay = (m.swapout_bps * 86400) / 1e9;
  const swapCard = card(
    {
      title: "Swap-induced NAND wear",
      subtitle: "Swap-outs write directly to the internal SSD.",
      iconName: "ssd",
      actions: [
        pill(
          m.swap_encrypted === null ? "Encryption unknown" : m.swap_encrypted ? "Encrypted" : "Unencrypted",
          m.swap_encrypted === null ? "neutral" : m.swap_encrypted ? "good" : "warn",
          { small: true },
        ),
      ],
    },
    kvGrid([
      { key: "Swap used", val: `${fmtBytes(m.swap_used_bytes)} / ${fmtBytes(m.swap_total_bytes)}`, tone: swapTone, mono: true },
      { key: "Swap free", val: fmtBytes(m.swap_free_bytes), mono: true },
      { key: "Swap-out rate", val: fmtBps(m.swapout_bps), tone: swapoutTone, mono: true },
      { key: "Projected (live)", val: `${projectedSwapGbDay.toFixed(1)} GB/d`, tone: toneLowerIsBetter(projectedSwapGbDay, 50, 250), mono: true },
      { key: "Swap-outs total", val: fmtBytes(m.swapouts_total_bytes), mono: true },
      { key: "Swap-ins total", val: fmtBytes(m.swapins_total_bytes), mono: true },
      { key: "Page-ins / outs", val: `${fmtNum(m.pageins_total)} / ${fmtNum(m.pageouts_total)}`, mono: true },
      { key: "Compress / decomp", val: `${fmtNum(m.compressions_total)} / ${fmtNum(m.decompressions_total)}`, mono: true },
    ]),
    m.swapfiles.length > 0
      ? el(
          "div",
          { cls: "stack-xs" },
          el("div", { cls: "field-label", text: `Swapfiles (${m.swapfile_count})` }),
          el(
            "div",
            { cls: "chip-row" },
            ...m.swapfiles.map((sf) => pill(`${sf.name}: ${fmtBytes(sf.size_bytes)}`, "neutral", { small: true })),
          ),
        )
      : el("div", { cls: "xsmall muted", text: "No active swapfiles reported." }),
  );

  const leakCandidates = (snap.leak_suspects.length > 0 ? snap.leak_suspects : snap.top_memory)
    .filter((p) => p.leak_slope_mib_per_min !== null)
    .sort((a, b) => (b.leak_slope_mib_per_min ?? 0) - (a.leak_slope_mib_per_min ?? 0))
    .slice(0, 10);

  const leakCard = card(
    {
      title: "Memory leak velocity",
      subtitle: "Processes ranked by rolling footprint growth rate.",
      iconName: "activity",
      flush: leakCandidates.length > 0,
    },
    leakCandidates.length === 0
      ? emptyState("No growth slopes yet", "Leak velocity populates after several telemetry samples.")
      : el(
          "div",
          { cls: "table-wrap" },
          el(
            "table",
            { cls: "data-table" },
            el(
              "thead",
              undefined,
              el(
                "tr",
                undefined,
                el("th", { text: "Process" }),
                el("th", { cls: "is-num", text: "Footprint" }),
                el("th", { cls: "is-num", text: "VSZ" }),
                el("th", { cls: "is-num", text: "Slope" }),
              ),
            ),
            el(
              "tbody",
              undefined,
              ...leakCandidates.map((p) =>
                el(
                  "tr",
                  { cls: "is-clickable", on: { click: () => ctx.openProcess(p.pid) } },
                  el("td", { cls: "is-primary", text: `${p.name} (${p.pid})` }),
                  el("td", { cls: "is-num", text: fmtBytes(p.footprint_bytes) }),
                  el("td", { cls: "is-num muted", text: fmtBytes(p.vsz_bytes) }),
                  el(
                    "td",
                    { cls: "is-num" },
                    pill(fmtSigned(p.leak_slope_mib_per_min, 2, " MiB/m"), toneLowerIsBetter(p.leak_slope_mib_per_min, 5, 25), { small: true }),
                  ),
                ),
              ),
            ),
          ),
        ),
  );

  container.appendChild(el("div", { cls: "grid-2" }, swapCard, leakCard));

  // Historical RAM & Swap timeline
  const hist = ctx.state.history;
  const memChartBox = el("div", { cls: "chart-box is-lg" });
  container.appendChild(
    card(
      {
        title: "RAM & swap history",
        subtitle: "Drag to zoom, double-click to reset.",
        iconName: "activity",
        actions: [hist ? pill(`Tier: ${hist.tier}`, "neutral", { small: true }) : null],
      },
      memChartBox,
    ),
  );

  // Collapsible Memory Terms Guide (open state preserved across live renders)
  container.appendChild(
    el(
      "details",
      {
        cls: "disclosure",
        attrs: { open: ctx.state.openDisclosures.has("memory-terms") },
        on: {
          toggle: (_ev, target) => {
            if (target.open) ctx.state.openDisclosures.add("memory-terms");
            else ctx.state.openDisclosures.delete("memory-terms");
          },
        },
      },
      el("summary", undefined, el("span", { text: "Memory terms guide: why 1.8 TB virtual size is normal" }), el("span", { cls: "xsmall muted", text: "Expand" })),
      el(
        "div",
        { cls: "grid-2 small muted" },
        el("div", undefined, el("strong", { text: "Physical footprint: " }), "Real private dirty and compressed RAM charged to a process. Use this to spot heavy apps."),
        el("div", undefined, el("strong", { text: "RSS: " }), "Resident pages including shared libraries. Adding RSS across helpers double-counts shared frameworks."),
        el("div", undefined, el("strong", { text: "Swap: " }), "Overflow pages written to SSD swapfiles. High swap-out rates shorten SSD lifespan."),
        el("div", undefined, el("strong", { text: "Virtual size (VSZ): " }), "Uncommitted 64-bit address reservations. V8, Electron, and Chromium routinely reserve 400 GB to 1.8 TB of guard space with zero RAM or SSD cost."),
      ),
    ),
  );

  ctx.registerCleanup(
    mountDualRingGauge(gaugeHost, {
      outerPct: m.used_pct,
      outerLabel: "RAM used",
      outerTone: pressTone,
      innerPct: Math.min(100, (m.combined_ratio_pct / 200) * 100),
      innerLabel: "Combined RAM + swap",
      innerTone: combTone,
      centerPrimary: fmtPct(m.combined_ratio_pct, 0),
      centerSecondary: "of physical RAM",
    }),
  );

  const pts = hist?.points ?? [];
  ctx.registerCleanup(
    mountLineChart(memChartBox, {
      timestamps: pts.map((p) => p.ts_ms),
      series: [
        { label: "RAM used", color: pal.accent, points: pts.map((p) => p.mem_used_avg_bytes), fill: true },
        { label: "Swap used", color: pal.crit, points: pts.map((p) => p.swap_used_max_bytes), fill: true },
        { label: "Antigravity", color: pal.accent2, points: pts.map((p) => p.agy_footprint_max_bytes), dashed: true },
      ],
      thresholds: m.total_bytes > 0 ? [{ level: m.total_bytes, label: "Physical RAM", tone: "warn" }] : undefined,
      formatY: (v) => fmtBytes(v, 1),
      ...bindChartZoom(ctx.state, "memory:ram"),
      ariaLabel: "Historical RAM, swap, and Antigravity memory footprint",
    }),
  );
}
