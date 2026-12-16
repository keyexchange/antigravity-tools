// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 5: CPU & Thermals — per-core topology matrix, load average, thermal/power,
// FD & process table headroom, network I/O chart, and runaway CPU suspects.

import { getChartPalette, mountLineChart, mountSparkline, renderStackedRibbon } from "../charts.js";
import { el } from "../dom.js";
import { clamp, fmtBps, fmtBytes, fmtNum, fmtPct, fmtTemp, fmtWatts, titleCase } from "../format.js";
import { toneForSeverity, toneLowerIsBetter } from "../polarity.js";
import { bindChartZoom, type ViewContext } from "../state.js";
import { card, emptyState, kpiCard, kvGrid, loadingState, meter, notice, pill } from "../ui.js";

export function renderCpu(container: HTMLElement, ctx: ViewContext): void {
  const snap = ctx.state.snapshot;
  if (!snap) {
    container.appendChild(card({ title: "CPU & thermals" }, loadingState("Loading CPU telemetry...")));
    return;
  }

  const { cpu, thermal, battery, fds, network } = snap;
  const pal = getChartPalette();
  const coresCount = Math.max(1, cpu.logical_cores);

  // 1. Global CPU & normalized load
  const loadRows = [
    ["1 min", cpu.load_1m],
    ["5 min", cpu.load_5m],
    ["15 min", cpu.load_15m],
  ] as const;

  container.appendChild(
    el(
      "div",
      { cls: "grid-split" },
      card(
        {
          title: "CPU utilization",
          subtitle: `${snap.host.cpu_brand || snap.host.arch} · ${cpu.logical_cores} logical (${cpu.perf_cores} P / ${cpu.eff_cores} E)`,
          iconName: "cpu",
          actions: [
            pill(fmtPct(cpu.total_pct), toneLowerIsBetter(cpu.total_pct, 75, 90), {
              bind: "cpu.total_pct",
              bindColor: "lower_is_better",
            }),
          ],
        },
        renderStackedRibbon(
          [
            { label: "User", amount: cpu.user_pct, color: pal.accent, formatted: fmtPct(cpu.user_pct) },
            { label: "System", amount: cpu.system_pct, color: pal.crit, formatted: fmtPct(cpu.system_pct) },
            { label: "Nice", amount: cpu.nice_pct, color: pal.accent2, formatted: fmtPct(cpu.nice_pct) },
            { label: "Idle", amount: cpu.idle_pct, color: pal.idle, formatted: fmtPct(cpu.idle_pct) },
          ],
          100,
        ),
        el(
          "div",
          { cls: "grid-3" },
          kpiCard({ label: "User", readout: fmtPct(cpu.user_pct), bindKey: "cpu.user_pct", bindColor: "lower_is_better", tone: "info" }),
          kpiCard({ label: "System", readout: fmtPct(cpu.system_pct), bindKey: "cpu.system_pct", bindColor: "lower_is_better", tone: toneLowerIsBetter(cpu.system_pct, 30, 50) }),
          kpiCard({ label: "Idle", readout: fmtPct(cpu.idle_pct), bindKey: "cpu.idle_pct", bindColor: "pass_rate", tone: "neutral" }),
        ),
      ),
      card(
        {
          title: "Normalized load average",
          subtitle: `Load divided by ${coresCount} logical cores (100% = fully saturated).`,
          iconName: "activity",
        },
        el(
          "div",
          { cls: "stack-sm" },
          ...loadRows.map(([lbl, val]) => {
            const normPct = (val / coresCount) * 100;
            return el(
              "div",
              { cls: "stack-xs" },
              el(
                "div",
                { cls: "row-between small" },
                el("span", { text: lbl }),
                el("span", { cls: "mono", text: `${val.toFixed(2)} (${fmtPct(normPct, 0)})` }),
              ),
              meter(normPct, toneLowerIsBetter(normPct, 75, 100), { maxPct: 150, markers: [{ at: 100, crit: true, label: "100% core count" }] }),
            );
          }),
        ),
      ),
    ),
  );

  // 2. Per-core topology matrix
  const sparkTargets: Array<{ host: HTMLElement; values: number[]; pct: number }> = [];
  const coreCount = cpu.cores.length;
  const coreCols = coreCount <= 4 ? Math.max(1, coreCount) : coreCount === 8 ? 4 : coreCount === 10 ? 5 : 6;
  const coreGrid = el("div", { cls: "core-grid", data: { cols: coreCols } });
  for (const c of cpu.cores) {
    const cluster = c.cluster === "P" || c.cluster === "E" ? c.cluster : "U";
    const sparkHost = el("div", { cls: "core-spark" });
    sparkTargets.push({
      host: sparkHost,
      values: ctx.state.rings.cores.get(c.core_index) ?? [c.total_pct],
      pct: c.total_pct,
    });
    coreGrid.appendChild(
      el(
        "div",
        { cls: "core-tile" },
        el(
          "div",
          { cls: "core-head" },
          el(
            "span",
            { cls: "row", styles: { gap: "5px" } },
            el("span", { cls: "core-cluster", text: cluster, data: { cluster }, title: cluster === "P" ? "Performance core" : cluster === "E" ? "Efficiency core" : "Unified core" }),
            el("span", { cls: "mono xsmall muted", text: `C${c.core_index}` }),
          ),
          el("span", { cls: "mono small", text: fmtPct(c.total_pct, 0) }),
        ),
        el(
          "div",
          { cls: "core-bar", title: `User ${fmtPct(c.user_pct, 0)} · System ${fmtPct(c.system_pct, 0)}` },
          el("div", { cls: "core-bar-user", styles: { width: `${clamp(c.user_pct, 0, 100).toFixed(1)}%` } }),
          el("div", { cls: "core-bar-sys", styles: { width: `${clamp(c.system_pct, 0, 100).toFixed(1)}%` } }),
        ),
        sparkHost,
      ),
    );
  }

  container.appendChild(
    card(
      {
        title: "Per-core topology",
        subtitle: "User (sky) and system (rose) share per core with rolling sparklines.",
        iconName: "cpu",
        actions: [
          pill(`P: ${cpu.perf_cores}`, "info", { small: true }),
          pill(`E: ${cpu.eff_cores}`, "good", { small: true }),
        ],
      },
      cpu.cores.length > 0 ? coreGrid : emptyState("No per-core samples available"),
    ),
  );

  // 3. Thermal & Power + FD & Process Table Headroom
  const thermalCard = card(
    {
      title: "Thermals & power",
      subtitle: "Thermal state, NVMe sensor, and battery telemetry.",
      iconName: "zap",
      actions: [pill(titleCase(thermal.state), toneForSeverity(thermal.state), { small: true })],
    },
    thermal.warning_note ? notice("warn", "Thermal note", thermal.warning_note) : null,
    kvGrid([
      { key: "NVMe temp", val: fmtTemp(thermal.nvme_temp_c), tone: toneLowerIsBetter(thermal.nvme_temp_c, 55, 70), mono: true },
      { key: "Battery temp", val: fmtTemp(thermal.battery_temp_c ?? battery.temperature_c), mono: true },
      ...(battery.present
        ? [
            { key: "Battery charge", val: fmtPct(battery.charge_pct, 0), mono: true },
            { key: "Power source", val: battery.is_charging ? "Charging" : battery.external_connected ? "AC power" : "Battery" },
            { key: "Battery health", val: fmtPct(battery.health_pct, 0), mono: true },
            { key: "Cycle count", val: fmtNum(battery.cycle_count), mono: true },
            { key: "Real-time power", val: fmtWatts(battery.power_watts), mono: true },
            { key: "Time remaining", val: battery.time_remaining_min !== null ? `${battery.time_remaining_min} min` : "—", mono: true },
          ]
        : [{ key: "Battery", val: "Not present (desktop/AC)" }]),
    ]),
    thermal.zones.length > 0
      ? el(
          "div",
          { cls: "chip-row" },
          ...thermal.zones.map((z) => pill(`${z.name}: ${fmtTemp(z.temp_c)}`, toneLowerIsBetter(z.temp_c, 70, 88), { small: true })),
        )
      : null,
  );

  const procPct = fds.max_procs > 0 ? (fds.proc_count / fds.max_procs) * 100 : 0;
  const fdCard = card(
    {
      title: "File descriptor & process headroom",
      subtitle: "Kernel table limits shared across all processes.",
      iconName: "sliders",
    },
    el(
      "div",
      { cls: "stack-xs" },
      el(
        "div",
        { cls: "row-between small" },
        el("span", { text: "Open file descriptors" }),
        el("span", { cls: "mono", text: `${fmtNum(fds.open_fds)} / ${fmtNum(fds.max_fds)} (${fmtPct(fds.used_pct)})` }),
      ),
      meter(fds.used_pct, toneLowerIsBetter(fds.used_pct, 75, 90), {
        size: "lg",
        markers: [{ at: 75, label: "75% warn" }, { at: 90, crit: true, label: "90% crit" }],
      }),
    ),
    el(
      "div",
      { cls: "stack-xs" },
      el(
        "div",
        { cls: "row-between small" },
        el("span", { text: "Process table" }),
        el("span", { cls: "mono", text: `${fmtNum(fds.proc_count)} / ${fmtNum(fds.max_procs)} (${fmtPct(procPct)})` }),
      ),
      meter(procPct, toneLowerIsBetter(procPct, 75, 90), {
        size: "lg",
        markers: [{ at: 75, label: "75% warn" }, { at: 90, crit: true, label: "90% crit" }],
      }),
    ),
    kvGrid([
      { key: "Max FDs per process", val: fmtNum(fds.max_fds_per_proc), mono: true },
      { key: "Orphan Agy procs", val: fmtNum(snap.processes_summary.orphan_agy_count), tone: snap.processes_summary.orphan_agy_count > 0 ? "warn" : "good", mono: true },
      { key: "Duplicate LS", val: fmtNum(snap.processes_summary.duplicate_ls_count), tone: snap.processes_summary.duplicate_ls_count > 0 ? "warn" : "good", mono: true },
      { key: "Indexing suspects", val: fmtNum(snap.processes_summary.indexing_loop_suspect_count), tone: snap.processes_summary.indexing_loop_suspect_count > 0 ? "crit" : "good", mono: true },
    ]),
  );

  container.appendChild(el("div", { cls: "grid-2" }, thermalCard, fdCard));

  // 4. Network I/O & Runaway CPU / Indexing-Loop Suspects
  const netBox = el("div", { cls: "chart-box" });
  const suspects = snap.top_cpu.slice(0, 8);

  container.appendChild(
    el(
      "div",
      { cls: "grid-2" },
      card(
        {
          title: "Network I/O",
          subtitle: `RX ${fmtBps(network.rx_bps)} · TX ${fmtBps(network.tx_bps)}`,
          iconName: "activity",
          actions: [
            pill(
              `Errors: ${network.rx_errors + network.tx_errors}`,
              network.rx_errors + network.tx_errors > 0 ? "warn" : "neutral",
              { small: true },
            ),
          ],
        },
        netBox,
        el(
          "div",
          { cls: "row-between xsmall muted mono" },
          el("span", { text: `Total RX ${fmtBytes(network.rx_total_bytes)}` }),
          el("span", { text: `Total TX ${fmtBytes(network.tx_total_bytes)}` }),
        ),
      ),
      card(
        {
          title: "Top CPU & indexing-loop suspects",
          subtitle: "Click any process to inspect or lower priority.",
          iconName: "processes",
          flush: suspects.length > 0,
        },
        suspects.length === 0
          ? emptyState("No active CPU suspects")
          : el(
              "div",
              { cls: "table-wrap" },
              el(
                "table",
                { cls: "data-table" },
                el(
                  "thead",
                  undefined,
                  el("tr", undefined, el("th", { text: "Process" }), el("th", { text: "Flags" }), el("th", { cls: "is-num", text: "CPU" }), el("th", { cls: "is-num", text: "Write/s" })),
                ),
                el(
                  "tbody",
                  undefined,
                  ...suspects.map((p) =>
                    el(
                      "tr",
                      { cls: "is-clickable", on: { click: () => ctx.openProcess(p.pid) } },
                      el("td", { cls: "is-primary", text: `${p.name} (${p.pid})` }),
                      el(
                        "td",
                        undefined,
                        p.is_indexing_suspect
                          ? pill("Indexing loop", "crit", { small: true })
                          : p.is_orphan
                            ? pill("Orphan", "warn", { small: true })
                            : el("span", { cls: "xsmall muted", text: p.app_group }),
                      ),
                      el("td", { cls: "is-num", text: fmtPct(p.cpu_pct) }),
                      el("td", { cls: "is-num", text: fmtBps(p.write_bps) }),
                    ),
                  ),
                ),
              ),
            ),
      ),
    ),
  );

  for (const t of sparkTargets) {
    ctx.registerCleanup(
      mountSparkline(t.host, t.values, {
        tone: toneLowerIsBetter(t.pct, 75, 90),
        minY: 0,
        maxY: 100,
      }),
    );
  }

  ctx.registerCleanup(
    mountLineChart(netBox, {
      timestamps: ctx.state.rings.timestamps,
      series: [
        { label: "RX", color: pal.accent, points: ctx.state.rings.netRxBps, fill: true },
        { label: "TX", color: pal.accent2, points: ctx.state.rings.netTxBps, fill: true },
      ],
      formatY: (v) => fmtBps(v),
      ...bindChartZoom(ctx.state, "cpu:net"),
      ariaLabel: "Live network receive and transmit throughput",
    }),
  );
}
