// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 2: SSD & Endurance — dual-ring gauge, lifespan forecaster, SMART 0x02,
// NAND specs, DWPD, mounted volumes, attribution donut, history, RAM-disk advisor.

import {
  getChartPalette,
  mountBarChart,
  mountDonutChart,
  mountDualRingGauge,
  mountLineChart,
  toneColor,
  type LineChartHandle,
} from "../charts.js";
import { el, setText } from "../dom.js";
import {
  categoryLabel,
  fmtBps,
  fmtBytes,
  fmtBytesDecimal,
  fmtDays,
  fmtNum,
  fmtPct,
  fmtRatio,
  fmtTemp,
  maskPath,
  maskSerial,
  smartSourceLabel,
  titleCase,
} from "../format.js";
import { toneForSeverity, toneHigherIsBetter, toneLowerIsBetter } from "../polarity.js";
import { bindChartZoom, type ViewContext } from "../state.js";
import { DEFAULT_TBW_PRESETS, type DailyWriter } from "../types.js";
import {
  adminButton,
  card,
  codeBlock,
  emptyState,
  formatError,
  kvGrid,
  loadingState,
  meter,
  notice,
  pill,
} from "../ui.js";

const CRITICAL_WARNING_BITS: ReadonlyArray<readonly [number, string]> = [
  [0x01, "Spare below threshold"],
  [0x02, "Temperature exceeded"],
  [0x04, "Reliability degraded"],
  [0x08, "Media read-only"],
  [0x10, "Volatile backup failed"],
];

function buildForecastOptions(
  writtenTbw: number,
  ratedTbw: number,
  lifetimeGbd: number | null,
  bootGbd: number | null,
  rollingGbd: number | null,
  whatIfGbd: number,
  pal: ReturnType<typeof getChartPalette>,
) {
  const years = [0, 1, 2, 3, 4, 5];
  const labels = years.map((y) => (y === 0 ? "Now" : `${y}y`));
  const project = (gbd: number): number[] =>
    years.map((y) => writtenTbw + (gbd * y * 365.25) / 1000);

  const series = [];
  if (lifetimeGbd !== null && lifetimeGbd >= 0) {
    series.push({ label: "Per power-on day", color: pal.accent, points: project(lifetimeGbd) });
  }
  if (bootGbd !== null && bootGbd >= 0) {
    series.push({ label: "Since boot", color: pal.accent2, points: project(bootGbd) });
  }
  if (rollingGbd !== null && rollingGbd >= 0) {
    series.push({ label: "Rolling", color: pal.warn, points: project(rollingGbd), dashed: true });
  }
  series.push({ label: `What-if (${whatIfGbd} GB/d)`, color: pal.crit, points: project(whatIfGbd), fill: true });

  return {
    labels,
    series,
    minY: 0,
    smooth: false,
    thresholds: [{ level: ratedTbw, label: `Ref ${ratedTbw} TBW`, tone: "crit" as const }],
    formatY: (v: number) => `${v.toFixed(0)} TB`,
    zoomable: false,
    ariaLabel: "Projected cumulative TBW over five years",
  };
}

function aggregateDailyWriters(items: readonly DailyWriter[]): Array<{ day: string; phys: number; logical: number }> {
  const map = new Map<string, { phys: number; logical: number }>();
  for (const row of items) {
    const cur = map.get(row.day_utc) ?? { phys: 0, logical: 0 };
    cur.phys += row.phys_written_bytes;
    cur.logical += row.logical_written_bytes;
    map.set(row.day_utc, cur);
  }
  return Array.from(map.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-14)
    .map(([day, totals]) => ({ day, phys: totals.phys, logical: totals.logical }));
}

export function renderSsd(container: HTMLElement, ctx: ViewContext): void {
  const detail = ctx.state.ssdDetail;
  const snap = ctx.state.snapshot;
  const ssd = detail?.ssd ?? snap?.ssd;
  if (!ssd) {
    container.appendChild(card({ title: "SSD & endurance" }, loadingState("Loading NVMe telemetry...")));
    return;
  }

  const pal = getChartPalette();
  const masked = ctx.state.prefs.privacyMask;
  const isAdmin = ctx.isAdmin();
  const volumes = detail?.volumes ?? snap?.volumes ?? [];
  const categories = detail?.by_category ?? snap?.processes_summary.by_category ?? [];
  const presets = detail?.nominal_tbw_presets?.length ? detail.nominal_tbw_presets : DEFAULT_TBW_PRESETS;
  const end = ssd.endurance;
  const smart = ssd.smart;

  if (!ssd.available) {
    container.appendChild(
      notice(
        "warn",
        "NVMe SMART telemetry unavailable",
        ssd.unavailable_reason ?? "No readable NVMe SMART controller was reported on this host.",
      ),
    );
  }

  const saveTbw = async (nextTbw: number): Promise<void> => {
    if (!Number.isFinite(nextTbw) || nextTbw < 10 || nextTbw > 100000) {
      ctx.toast({ title: "Invalid TBW", message: "Enter a number between 10 and 100,000 TBW.", tone: "warn" });
      return;
    }
    try {
      await ctx.api.updateSettings({ rated_tbw: Math.round(nextTbw) });
      ctx.toast({ title: "Rated TBW updated", message: `Nominal reference set to ${Math.round(nextTbw)} TBW.`, tone: "good" });
      await ctx.refreshView("ssd");
    } catch (err) {
      ctx.toast({ title: "Could not save TBW", message: formatError(err), tone: "crit" });
    }
  };

  // 1. Dual-Ring Endurance Gauge + TBW presets
  const ctrlPct = end.controller_used_pct ?? smart.percentage_used;
  const tbwPct = end.tbw_used_pct;
  const ctrlTone = toneLowerIsBetter(ctrlPct, 20, 80);
  const tbwTone = toneLowerIsBetter(tbwPct, 50, 80);
  const ringHost = el("div", { cls: "gauge-wrap" });

  const customInput = el("input", {
    cls: "input input-sm input-num",
    attrs: { type: "number", min: 10, max: 100000, step: 50, "aria-label": "Custom rated TBW", disabled: !isAdmin },
  });
  customInput.value = String(end.rated_tbw);

  const presetChips = el(
    "div",
    { cls: "chip-row" },
    ...presets.map((pr) =>
      el("button", {
        cls: pr.rated_tbw === end.rated_tbw ? "chip is-active" : "chip",
        text: `${pr.rated_tbw} TBW`,
        title: !isAdmin ? "Requires admin token" : pr.label,
        attrs: { type: "button", disabled: !isAdmin },
        on: { click: () => void saveTbw(pr.rated_tbw) },
      }),
    ),
  );

  const enduranceCard = card(
    {
      title: "NVMe endurance",
      subtitle: "Outer ring: controller wear. Inner ring: nominal TBW reference (not a vendor-published spec).",
      iconName: "ssd",
      actions: [pill(ssd.smart_status || "Unknown", toneForSeverity(ssd.smart_status), { small: true })],
    },
    ringHost,
    el(
      "div",
      { cls: "legend" },
      el("span", { cls: "legend-item" }, el("span", { cls: "legend-swatch", styles: { "background-color": toneColor(pal, ctrlTone) } }), `Controller: ${fmtPct(ctrlPct, 0)}`),
      el("span", { cls: "legend-item" }, el("span", { cls: "legend-swatch", styles: { "background-color": tbwTone === "good" ? pal.accent : toneColor(pal, tbwTone) } }), `Nominal TBW: ${fmtPct(tbwPct, 1)} (${end.tbw_written !== null ? end.tbw_written.toFixed(2) : "—"} / ${end.rated_tbw} TB)`),
    ),
    el("div", { cls: "field-label", text: "Nominal TBW reference (not vendor-published spec)" }),
    presetChips,
    el(
      "div",
      { cls: "row-wrap" },
      el("span", { cls: "small muted", text: "Custom TBW:" }),
      customInput,
      adminButton(isAdmin, "Save", {
        cls: "btn btn-sm btn-primary",
        onClick: () => void saveTbw(Number(customInput.value)),
      }),
    ),
  );

  // 2. Interactive Lifespan & Burn-Rate Forecaster (never fabricate when SMART is unavailable)
  const hasWritten = ssd.available && (end.tbw_written !== null || smart.bytes_written_total !== null);
  const writtenTbw = hasWritten
    ? (end.tbw_written ?? (smart.bytes_written_total as number) / 1e12)
    : null;
  const initialWhatIf =
    ctx.state.whatIfGbPerDay ??
    Math.max(10, Math.min(2000, Math.round(end.rolling_gb_per_day ?? end.boot_gb_per_day ?? end.lifetime_gb_per_day ?? 100)));
  const remainingTbw = writtenTbw !== null ? Math.max(0, end.rated_tbw - writtenTbw) : null;
  const whatIfReadout = el("span", { cls: "mono small", text: `${initialWhatIf} GB/day` });
  const whatIfEta = el("span", {
    cls: "mono small muted",
    text:
      remainingTbw !== null
        ? `Projected remaining: ${fmtDays((remainingTbw * 1000) / Math.max(1, initialWhatIf))}`
        : "Projected remaining: —",
  });
  const forecastBox = el("div", { cls: hasWritten ? "chart-box" : "chart-box is-static" });
  if (!hasWritten) {
    forecastBox.appendChild(
      emptyState(
        "No SMART write total available",
        "Remaining lifespan cannot be projected until NVMe SMART reports total bytes written.",
        "ssd",
      ),
    );
  }
  let forecastHandle: LineChartHandle | null = null;

  const slider = el("input", {
    cls: "range-input",
    attrs: {
      type: "range",
      min: 5,
      max: 2000,
      step: 5,
      disabled: !hasWritten,
      "aria-label": "What-if daily write rate in GB per day",
    },
    on: {
      input: (_ev, target) => {
        if (writtenTbw === null || remainingTbw === null) return;
        const gbd = Number(target.value);
        ctx.state.whatIfGbPerDay = gbd;
        setText(whatIfReadout, `${gbd} GB/day`);
        setText(whatIfEta, `Projected remaining: ${fmtDays((remainingTbw * 1000) / Math.max(1, gbd))}`);
        forecastHandle?.update(
          buildForecastOptions(writtenTbw, end.rated_tbw, end.lifetime_gb_per_day, end.boot_gb_per_day, end.rolling_gb_per_day, gbd, pal),
        );
      },
    },
  });
  slider.value = String(initialWhatIf);

  const forecastLegend = el(
    "div",
    { cls: "legend" },
    ...[
      end.lifetime_gb_per_day !== null ? ["Per power-on day", pal.accent, false] : null,
      end.boot_gb_per_day !== null ? ["Since boot", pal.accent2, false] : null,
      end.rolling_gb_per_day !== null ? ["Rolling", pal.warn, true] : null,
      ["What-if", pal.crit, false],
      [`Ref ${end.rated_tbw} TBW`, pal.crit, true],
    ]
      .filter((x): x is [string, string, boolean] => x !== null)
      .map(([lbl, col, dashed]) =>
        el(
          "span",
          { cls: "legend-item" },
          el("span", {
            cls: dashed ? "legend-swatch is-dashed" : "legend-swatch",
            styles: dashed ? { "border-top-color": col } : { "background-color": col },
          }),
          lbl,
        ),
      ),
  );

  const forecastCard = card(
    {
      title: "Lifespan & burn-rate forecaster",
      subtitle: "Projection only — extrapolates constant daily writes against the nominal TBW reference.",
      iconName: "activity",
      actions: [pill("Projection", "info", { small: true })],
    },
    forecastLegend,
    forecastBox,
    el(
      "div",
      { cls: "stack-xs" },
      el(
        "div",
        { cls: "row-between" },
        el("span", { cls: "small", text: "What-if write rate" }),
        el("div", { cls: "row", styles: { gap: "6px" } }, whatIfReadout, el("span", { cls: "muted", text: "·" }), whatIfEta),
      ),
      slider,
    ),
    kvGrid(
      [
        {
          key: "Per power-on day",
          val: end.lifetime_gb_per_day !== null ? `${end.lifetime_gb_per_day.toFixed(1)} GB/d` : "—",
          mono: true,
          title: "Total bytes written divided by (power-on hours / 24); excludes sleep time",
        },
        { key: "Since-boot rate", val: end.boot_gb_per_day !== null ? `${end.boot_gb_per_day.toFixed(1)} GB/d` : "—", mono: true },
        { key: "Rolling rate", val: end.rolling_gb_per_day !== null ? `${end.rolling_gb_per_day.toFixed(1)} GB/d` : "—", mono: true },
        {
          key: "Est. left (nominal)",
          val: fmtDays(end.est_days_remaining_nominal),
          mono: true,
          title: "Estimated days remaining at the since-boot write rate (falls back to lifetime power-on-day rate)",
        },
        {
          key: "Est. left (POH, ctrl)",
          val: fmtDays(end.est_days_remaining_controller),
          mono: true,
          title: "Active power-on days remaining based on controller wear and power-on hours (excludes sleep time)",
        },
        { key: "Per power-on hour", val: end.lifetime_gb_per_poh !== null ? `${end.lifetime_gb_per_poh.toFixed(2)} GB/h` : "—", mono: true },
      ],
      "kv-grid-3",
    ),
  );

  container.appendChild(el("div", { cls: "grid-split" }, forecastCard, enduranceCard));

  // 3. NVMe SMART Log Page 0x02 + Decoded 5-bit critical_warning + NAND hardware
  const warnPills = CRITICAL_WARNING_BITS.map(([bit, label]) => {
    const active = ssd.available && (smart.critical_warning & bit) !== 0;
    return pill(
      `${label}: ${!ssd.available ? "Unavailable" : active ? "Set" : "Clear"}`,
      !ssd.available ? "neutral" : active ? "crit" : "good",
      { small: true },
    );
  });
  for (const extra of smart.warning_flags) {
    warnPills.push(pill(extra, "crit", { small: true }));
  }

  const smartCard = card(
    {
      title: "NVMe SMART log page 0x02",
      subtitle: ssd.available
        ? `Critical warning byte: 0x${smart.critical_warning.toString(16).padStart(2, "0")}`
        : "Critical warning byte: Unavailable",
      iconName: "shield",
      actions: [pill(smartSourceLabel(ssd.source_kind), "neutral", { small: true, title: `Source: ${ssd.source_kind}` })],
    },
    el("div", { cls: "chip-row" }, ...warnPills),
    kvGrid([
      { key: "Temperature", val: fmtTemp(smart.temperature_c), tone: toneLowerIsBetter(smart.temperature_c, 55, 70), mono: true },
      {
        key: "Available spare",
        val: fmtPct(smart.available_spare_pct, 0),
        tone:
          smart.available_spare_pct !== null && smart.spare_threshold_pct !== null
            ? smart.available_spare_pct <= smart.spare_threshold_pct
              ? "crit"
              : "good"
            : "neutral",
        mono: true,
      },
      { key: "Spare threshold", val: fmtPct(smart.spare_threshold_pct, 0), mono: true },
      { key: "Percentage used", val: fmtPct(smart.percentage_used, 0), tone: ctrlTone, mono: true },
      { key: "Total written", val: fmtBytesDecimal(smart.bytes_written_total, 2), mono: true },
      { key: "Total read", val: fmtBytesDecimal(smart.bytes_read_total, 2), mono: true },
      { key: "Data units written", val: fmtNum(smart.data_units_written), mono: true },
      { key: "Data units read", val: fmtNum(smart.data_units_read), mono: true },
      { key: "Host write cmds", val: fmtNum(smart.host_write_cmds), mono: true },
      { key: "Host read cmds", val: fmtNum(smart.host_read_cmds), mono: true },
      { key: "Controller busy", val: smart.controller_busy_min !== null ? `${fmtNum(smart.controller_busy_min)} min` : "—", mono: true },
      { key: "Power-on hours", val: fmtNum(smart.power_on_hours), mono: true },
      { key: "Power cycles", val: fmtNum(smart.power_cycles), mono: true },
      { key: "Unsafe shutdowns", val: fmtNum(smart.unsafe_shutdowns), mono: true },
      { key: "Media errors", val: fmtNum(smart.media_errors), tone: smart.media_errors === null ? "neutral" : smart.media_errors > 0 ? "crit" : "good", mono: true },
      { key: "Error log entries", val: fmtNum(smart.error_log_entries), mono: true },
    ]),
  );

  const nand = ssd.nand_info;
  const hwCard = card(
    {
      title: "NAND hardware & identity",
      subtitle: `${ssd.model_name || "Unknown device"} (${ssd.device_id || "—"})`,
      iconName: "layers",
    },
    kvGrid([
      { key: "Capacity", val: ssd.capacity_bytes > 0 ? fmtBytesDecimal(ssd.capacity_bytes) : "—", mono: true },
      { key: "Firmware", val: ssd.firmware_rev || "—", mono: true },
      { key: "Serial (masked)", val: maskSerial(ssd.serial_masked, masked), mono: true },
      { key: "Block size", val: ssd.block_size_bytes > 0 ? fmtBytes(ssd.block_size_bytes, 0) : "—", mono: true },
      { key: "TRIM", val: ssd.trim_supported === null ? "—" : ssd.trim_supported ? "Supported" : "Disabled" },
      { key: "NAND vendor", val: nand.vendor ?? "—" },
      { key: "Cell type", val: nand.cell_type ?? (nand.bits_per_cell ? `${nand.bits_per_cell} bpc` : "—") },
      { key: "NAND page size", val: fmtBytes(nand.page_size_bytes, 0), mono: true },
      { key: "Chip ID", val: nand.chip_id ?? "—", mono: true },
      { key: "Encryption", val: nand.encryption ?? "—" },
    ]),
    el("div", { cls: "field-label", text: "DWPD & write-to-read ratio" }),
    kvGrid([
      { key: "DWPD (lifetime)", val: end.dwpd_lifetime !== null ? end.dwpd_lifetime.toFixed(3) : "—", mono: true },
      { key: "DWPD (since boot)", val: end.dwpd_boot !== null ? end.dwpd_boot.toFixed(3) : "—", mono: true },
      { key: "Write / read ratio", val: fmtRatio(ssd.io.write_to_read_ratio), mono: true },
      { key: "Boot written", val: fmtBytes(ssd.io.boot_write_bytes), mono: true },
      { key: "Boot read", val: fmtBytes(ssd.io.boot_read_bytes), mono: true },
      { key: "Live IOPS (R / W)", val: `${fmtNum(ssd.io.read_iops)} / ${fmtNum(ssd.io.write_iops)}`, mono: true },
      { key: "I/O errors (R / W)", val: `${ssd.io.read_errors} / ${ssd.io.write_errors}`, tone: ssd.io.read_errors + ssd.io.write_errors > 0 ? "crit" : "good", mono: true },
      { key: "Free-space WAF risk", val: titleCase(end.free_space_waf_risk), tone: toneForSeverity(end.free_space_waf_risk) },
    ]),
  );

  container.appendChild(el("div", { cls: "grid-split" }, smartCard, hwCard));

  // 4. Mounted Volumes & Free-Space WAF Risk
  const volBody =
    volumes.length === 0
      ? emptyState("No mounted volumes reported")
      : el(
          "div",
          { cls: "stack-sm" },
          ...volumes.map((v) => {
            const vTone = toneHigherIsBetter(v.free_pct, 20, 10);
            return el(
              "div",
              { cls: "stack-xs" },
              el(
                "div",
                { cls: "row-between small" },
                el(
                  "span",
                  { cls: "row-wrap" },
                  el("strong", { cls: "mono", text: maskPath(v.mount_point, masked) }),
                  el("span", { cls: "xsmall muted", text: `${v.fs_type} · ${v.device}` }),
                  v.is_primary_data ? pill("Primary data", "info", { small: true }) : null,
                  pill(`WAF risk: ${v.waf_risk}`, toneForSeverity(v.waf_risk), { small: true }),
                ),
                el("span", {
                  cls: "mono xsmall",
                  text: `${fmtBytes(v.used_bytes)} / ${fmtBytes(v.total_bytes)} (${fmtPct(v.free_pct, 1)} free)`,
                }),
              ),
              meter(v.used_pct, vTone, {
                markers: [
                  { at: 80, label: "80% used — elevated garbage collection" },
                  { at: 90, crit: true, label: "90% used — high write amplification" },
                ],
              }),
            );
          }),
        );

  // 5. Category Write Attribution Donut + Table
  const donutHost = el("div", { cls: "donut-wrap" });
  const catTable =
    categories.length === 0
      ? emptyState("No category data yet")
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
                el("th", { text: "Category" }),
                el("th", { cls: "is-num", text: "Procs" }),
                el("th", { cls: "is-num", text: "Physical" }),
                el("th", { cls: "is-num", text: "Logical" }),
                el("th", { cls: "is-num", text: "Rate" }),
              ),
            ),
            el(
              "tbody",
              undefined,
              ...categories.map((c, idx) =>
                el(
                  "tr",
                  undefined,
                  el(
                    "td",
                    { cls: "is-primary" },
                    el(
                      "span",
                      { cls: "row", styles: { gap: "6px" } },
                      el("span", { cls: "legend-swatch", styles: { "background-color": pal.series[idx % pal.series.length] } }),
                      c.label || categoryLabel(c.category),
                    ),
                  ),
                  el("td", { cls: "is-num", text: fmtNum(c.proc_count) }),
                  el("td", { cls: "is-num", text: fmtBytes(c.phys_written_bytes) }),
                  el("td", { cls: "is-num", text: fmtBytes(c.logical_written_bytes) }),
                  el("td", { cls: "is-num", text: fmtBps(c.write_bps) }),
                ),
              ),
            ),
          ),
        );

  container.appendChild(
    el(
      "div",
      { cls: "grid-2" },
      card(
        {
          title: "Mounted volumes & free-space risk",
          subtitle: "Markers show 80% and 90% fullness, where SSD garbage collection amplifies writes.",
          iconName: "folder",
        },
        volBody,
      ),
      card(
        {
          title: "Write attribution by category",
          subtitle: "Physical vs. logical bytes written across active processes.",
          iconName: "layers",
        },
        el("div", { cls: "donut-layout" }, donutHost, catTable),
      ),
    ),
  );

  // 6. Historical Daily Writers & SMART TBW
  const dailyBox = el("div", { cls: "chart-box" });
  const smartHistBox = el("div", { cls: "chart-box" });
  const dailyAgg = aggregateDailyWriters(detail?.daily_writers ?? ctx.state.history?.daily_writers ?? []);
  const smartHist = detail?.smart_history ?? ctx.state.history?.smart_points ?? [];

  container.appendChild(
    el(
      "div",
      { cls: "grid-2" },
      card(
        {
          title: "Daily writes history",
          subtitle: "Persisted physical and logical writes per UTC day (survives reboots).",
          iconName: "activity",
        },
        dailyBox,
      ),
      card(
        {
          title: "SMART cumulative TBW",
          subtitle: "Delta-suppressed controller snapshots over time.",
          iconName: "ssd",
        },
        smartHistBox,
      ),
    ),
  );

  // 7. RAM-Disk / tmpfs Scratch Advisor
  const rd = detail?.ramdisk_advice;
  if (rd) {
    container.appendChild(
      card(
        {
          title: "RAM-disk / tmpfs scratch advisor",
          subtitle: "Only recommended when at least 8 GiB RAM is free, swap is below 2 GiB, and memory pressure is normal.",
          iconName: "terminal",
          actions: [pill(rd.recommended ? "Recommended" : "Not advised now", rd.recommended ? "good" : "warn", { small: true })],
        },
        notice(rd.recommended ? "info" : "warn", `${rd.platform} · ${fmtBytes(rd.available_ram_bytes)} available RAM`, rd.reason),
        el(
          "div",
          { cls: "grid-2" },
          el(
            "div",
            { cls: "stack-xs" },
            el("div", { cls: "field-label", text: `Create scratch volume (${rd.suggested_size_mib} MiB)` }),
            codeBlock(rd.create_command || "No command available", (ok) => {
              if (ok) ctx.toast({ title: "Copied create command", tone: "info" });
            }),
          ),
          el(
            "div",
            { cls: "stack-xs" },
            el("div", { cls: "field-label", text: "Unmount when finished" }),
            codeBlock(rd.unmount_command || "No command available", (ok) => {
              if (ok) ctx.toast({ title: "Copied unmount command", tone: "info" });
            }),
          ),
        ),
      ),
    );
  }

  // Mount canvases
  ctx.registerCleanup(
    mountDualRingGauge(ringHost, {
      outerPct: ctrlPct,
      outerLabel: "Controller wear",
      outerTone: ctrlTone,
      innerPct: tbwPct,
      innerLabel: "Nominal TBW",
      innerTone: tbwTone === "good" ? "info" : tbwTone,
      centerPrimary: ctrlPct !== null ? `${Math.round(ctrlPct)}%` : "—",
      centerSecondary: "controller used",
    }),
  );

  if (writtenTbw !== null) {
    forecastHandle = mountLineChart(
      forecastBox,
      buildForecastOptions(writtenTbw, end.rated_tbw, end.lifetime_gb_per_day, end.boot_gb_per_day, end.rolling_gb_per_day, initialWhatIf, pal),
    );
    ctx.registerCleanup(forecastHandle);
  }

  ctx.registerCleanup(
    mountDonutChart(donutHost, {
      slices: categories.map((c, idx) => ({
        label: c.label || categoryLabel(c.category),
        amount: c.phys_written_bytes,
        color: pal.series[idx % pal.series.length],
      })),
      formatVal: (v) => fmtBytes(v, 1),
      centerLabel: "Physical",
    }),
  );

  ctx.registerCleanup(
    mountBarChart(dailyBox, {
      items: dailyAgg.map((d) => ({
        label: d.day.slice(5),
        amount: d.phys,
        secondary: d.logical,
        color: pal.accent,
      })),
      primaryLabel: "Physical",
      secondaryLabel: "Logical",
      formatY: (v) => fmtBytes(v, 0),
      emptyText: "No daily write rollups yet",
      ariaLabel: "Daily physical and logical writes",
    }),
  );

  ctx.registerCleanup(
    mountLineChart(smartHistBox, {
      timestamps: smartHist.map((s) => s.captured_at_ms),
      series: [
        {
          label: "Written (TB)",
          color: pal.accent2,
          points: smartHist.map((s) => (s.bytes_written_total !== null ? s.bytes_written_total / 1e12 : null)),
          fill: true,
        },
      ],
      formatY: (v) => `${v.toFixed(2)} TB`,
      ...bindChartZoom(ctx.state, "ssd:smart"),
      emptyText: "No SMART snapshots saved yet",
      ariaLabel: "Historical SMART cumulative TBW",
    }),
  );
}
