// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Slide-over Process Inspector Drawer with lineage, rolling charts, and guarded actions.

import { getChartPalette, mountLineChart, type LineChartHandle } from "./charts.js";
import { clear, el } from "./dom.js";
import {
  categoryLabel,
  fmtBps,
  fmtBytes,
  fmtDurationSec,
  fmtNum,
  fmtPct,
  fmtRatio,
  fmtSigned,
  maskPath,
  maskText,
  maskUser,
} from "./format.js";
import { icon } from "./icons.js";
import { toneLowerIsBetter } from "./polarity.js";
import type { ViewContext } from "./state.js";
import type { ProcessAction, ProcessDetailResponse } from "./types.js";
import {
  adminButton,
  codeBlock,
  formatError,
  kvGrid,
  loadingState,
  notice,
  openConfirmModal,
  openDrawer,
  pill,
  toggleSwitch,
  type DrawerHandle,
} from "./ui.js";

const ACTION_SPECS: ReadonlyArray<{
  action: ProcessAction;
  label: string;
  cls: string;
  danger: boolean;
  desc: string;
}> = [
  { action: "renice", label: "Lower priority", cls: "btn btn-sm", danger: false, desc: "Increase nice value by +10 so interactive work stays responsive." },
  { action: "pause", label: "Pause", cls: "btn btn-sm btn-warn", danger: false, desc: "Send SIGSTOP to temporarily freeze this process." },
  { action: "resume", label: "Resume", cls: "btn btn-sm", danger: false, desc: "Send SIGCONT to resume a paused process." },
  { action: "term", label: "Stop (SIGTERM)", cls: "btn btn-sm btn-warn", danger: true, desc: "Ask the process to shut down gracefully and flush open work." },
  { action: "kill", label: "Force kill (SIGKILL)", cls: "btn btn-sm btn-danger", danger: true, desc: "Terminate immediately without cleanup. Use only if SIGTERM hangs." },
];

export function openProcessDrawer(ctx: ViewContext, pid: number): DrawerHandle {
  let closed = false;
  const charts: LineChartHandle[] = [];
  const disposeCharts = (): void => {
    while (charts.length > 0) charts.pop()?.destroy();
  };

  const drawer = openDrawer(`Process ${pid}`, "Loading details...", () => {
    closed = true;
    disposeCharts();
  });
  drawer.body.appendChild(loadingState(`Inspecting PID ${pid}...`));

  let dryRun = false;

  const renderDetail = (detail: ProcessDetailResponse): void => {
    disposeCharts();
    clear(drawer.body);
    const p = detail.process;
    const masked = ctx.state.prefs.privacyMask;
    const host = ctx.state.snapshot?.host.hostname;
    const user = ctx.state.snapshot?.host.username;

    clear(drawer.headMeta);
    drawer.headMeta.appendChild(
      el(
        "div",
        { cls: "row-wrap" },
        el("h2", { cls: "modal-title", text: p.name }),
        pill(categoryLabel(p.category), p.category === "antigravity" ? "info" : "neutral", { small: true }),
        p.is_protected ? pill("Protected", "neutral", { small: true }) : null,
        p.is_orphan ? pill("Orphan", "warn", { small: true }) : null,
        p.is_stale_binary ? pill("Stale binary", "warn", { small: true }) : null,
        p.is_leak_suspect ? pill("Leak suspect", "warn", { small: true }) : null,
        p.is_indexing_suspect ? pill("Indexing loop", "crit", { small: true }) : null,
      ),
    );
    drawer.headMeta.appendChild(
      el("div", {
        cls: "xsmall muted mono",
        text: `PID ${p.pid} · PPID ${p.ppid} · ${maskUser(p.user, masked)} · ${p.app_group} · up ${fmtDurationSec(p.elapsed_sec)}`,
      }),
    );

    if (p.is_protected && p.protected_reason) {
      drawer.body.appendChild(notice("info", "Protected by safety interlock", p.protected_reason));
    }

    drawer.body.appendChild(
      kvGrid([
        { key: "CPU", val: fmtPct(p.cpu_pct), tone: toneLowerIsBetter(p.cpu_pct, 75, 90), mono: true },
        { key: "Footprint", val: fmtBytes(p.footprint_bytes), mono: true },
        { key: "Peak footprint", val: fmtBytes(p.peak_footprint_bytes), mono: true },
        { key: "RSS / VSZ", val: `${fmtBytes(p.rss_bytes)} / ${fmtBytes(p.vsz_bytes)}`, mono: true },
        { key: "Physical writes", val: p.io_available ? fmtBytes(p.phys_written_bytes) : "Unavailable", tone: p.io_available ? undefined : "neutral", mono: true },
        { key: "Logical writes", val: p.io_available ? fmtBytes(p.logical_written_bytes) : "Unavailable", tone: p.io_available ? undefined : "neutral", mono: true },
        { key: "Write rate", val: p.io_available ? fmtBps(p.write_bps) : "Unavailable", tone: p.io_available ? toneLowerIsBetter(p.write_bps / 1048576, 25, 100) : "neutral", mono: true },
        { key: "Read rate", val: p.io_available ? fmtBps(p.read_bps) : "Unavailable", tone: p.io_available ? undefined : "neutral", mono: true },
        { key: "Write amp / W:R", val: `${fmtRatio(p.write_amp_ratio)} / ${fmtRatio(p.write_to_read_ratio)}`, mono: true },
        { key: "Leak slope", val: fmtSigned(p.leak_slope_mib_per_min, 2, " MiB/m"), tone: toneLowerIsBetter(p.leak_slope_mib_per_min, 5, 25), mono: true },
        { key: "Open FDs", val: fmtNum(p.open_fds), mono: true },
        { key: "Wakeups (int / idle)", val: `${fmtNum(p.interrupt_wakeups)} / ${fmtNum(p.idle_wakeups)}`, mono: true },
      ]),
    );

    // Rolling mini history charts (separate scales for CPU, footprint, and write rate)
    const pal = getChartPalette();
    const cpuBox = el("div", { cls: "chart-box is-sm" });
    const memBox = el("div", { cls: "chart-box is-sm" });
    const ioBox = el("div", { cls: "chart-box is-sm" });
    drawer.body.appendChild(
      el("div", { cls: "stack-xs" }, el("div", { cls: "field-label", text: "Recent CPU" }), cpuBox),
    );
    drawer.body.appendChild(
      el("div", { cls: "stack-xs" }, el("div", { cls: "field-label", text: "Recent memory footprint" }), memBox),
    );
    drawer.body.appendChild(
      el("div", { cls: "stack-xs" }, el("div", { cls: "field-label", text: "Recent write rate" }), ioBox),
    );
    const ts = detail.history.map((h) => h.ts_ms);
    charts.push(
      mountLineChart(cpuBox, {
        timestamps: ts,
        series: [{ label: "CPU %", color: pal.accent, points: detail.history.map((h) => h.cpu_pct), fill: true }],
        minY: 0,
        formatY: (v) => `${v.toFixed(0)}%`,
        zoomable: false,
        emptyText: "No recent samples yet",
        ariaLabel: "Process CPU history",
      }),
    );
    charts.push(
      mountLineChart(memBox, {
        timestamps: ts,
        series: [{ label: "Footprint", color: pal.accent2, points: detail.history.map((h) => h.footprint_bytes), fill: true }],
        minY: 0,
        formatY: (v) => fmtBytes(v, 0),
        zoomable: false,
        emptyText: "No recent samples yet",
        ariaLabel: "Process footprint history",
      }),
    );
    charts.push(
      mountLineChart(ioBox, {
        timestamps: ts,
        series: [{ label: "Write/s", color: pal.warn, points: detail.history.map((h) => h.write_bps), fill: true }],
        minY: 0,
        formatY: (v) => fmtBps(v),
        zoomable: false,
        emptyText: "No recent samples yet",
        ariaLabel: "Process write rate history",
      }),
    );

    // Parent lineage
    const lineageWrap = el("div", { cls: "lineage-chain" });
    if (detail.parent_chain.length === 0) {
      lineageWrap.appendChild(el("span", { cls: "small muted", text: "No parent chain recorded." }));
    } else {
      detail.parent_chain.forEach((node, idx) => {
        if (idx > 0) lineageWrap.appendChild(icon("chevronRight", "icon-sm faint"));
        lineageWrap.appendChild(
          el("button", {
            cls: "lineage-node",
            text: `${node.name} (${node.pid})`,
            attrs: { type: "button" },
            on: {
              click: () => {
                drawer.close();
                ctx.openProcess(node.pid);
              },
            },
          }),
        );
      });
    }
    drawer.body.appendChild(
      el("div", { cls: "stack-xs" }, el("div", { cls: "field-label", text: "Parent lineage" }), lineageWrap),
    );

    // Children
    if (detail.children.length > 0) {
      drawer.body.appendChild(
        el(
          "div",
          { cls: "stack-xs" },
          el("div", { cls: "field-label", text: `Child processes (${detail.children.length})` }),
          el(
            "div",
            { cls: "chip-row" },
            ...detail.children.slice(0, 24).map((ch) =>
              el("button", {
                cls: "lineage-node",
                text: `${ch.name} (${ch.pid}) · ${fmtBytes(ch.footprint_bytes)}`,
                attrs: { type: "button" },
                on: {
                  click: () => {
                    drawer.close();
                    ctx.openProcess(ch.pid);
                  },
                },
              }),
            ),
          ),
        ),
      );
    }

    // Executable & redacted command line
    drawer.body.appendChild(
      el(
        "div",
        { cls: "stack-xs" },
        el("div", { cls: "field-label", text: "Executable path" }),
        el("div", { cls: "mono xsmall muted break-all", text: maskPath(p.exe_path, masked) }),
        el("div", { cls: "field-label", text: "Command line (secrets redacted)" }),
        codeBlock(maskText(p.cmdline_redacted || p.exe_path || p.name, masked, host, user)),
      ),
    );

    // Safety-guarded process actions
    const actionBtns = ACTION_SPECS.map((spec) => {
      const allowed = !p.is_protected && detail.allowed_actions.includes(spec.action);
      const reason = p.is_protected
        ? p.protected_reason ?? "Protected process"
        : !allowed
          ? "Action not permitted for this process"
          : spec.desc;
      return adminButton(ctx.isAdmin(), spec.label, {
        cls: spec.cls,
        disabled: !allowed,
        disabledReason: reason,
        title: spec.desc,
        onClick: () => {
          const reasonInput = el("input", {
            cls: "input",
            attrs: { type: "text", placeholder: "Optional reason for audit log", maxlength: 500 },
          });
          openConfirmModal({
            title: `${dryRun ? "Dry run: " : ""}${spec.label} — ${p.name} (${p.pid})`,
            message: spec.desc,
            detail: el(
              "div",
              { cls: "stack-sm" },
              dryRun
                ? notice("info", "Dry-run enabled", "No signal will be sent. The interlock check and audit entry will run.")
                : null,
              el("div", { cls: "field" }, el("label", { cls: "field-label", text: "Reason" }), reasonInput),
            ),
            approveLabel: dryRun ? "Run dry-run" : spec.label,
            danger: spec.danger && !dryRun,
            onApprove: async () => {
              const res = await ctx.api.processAction(p.pid, {
                action: spec.action,
                nice_delta: spec.action === "renice" ? 10 : undefined,
                dry_run: dryRun,
                reason: reasonInput.value.trim() || undefined,
              });
              ctx.toast({
                title: `${spec.label}: ${res.outcome}`,
                message: ctx.mask(res.message),
                tone: res.ok ? (res.dry_run ? "info" : "good") : "crit",
              });
              await ctx.refreshView();
            },
          });
        },
      });
    });

    drawer.body.appendChild(
      el(
        "div",
        { cls: "stack-sm" },
        el(
          "div",
          { cls: "row-between" },
          el("div", { cls: "field-label", text: "Process controls" }),
          toggleSwitch(dryRun, "Dry-run only", (next) => {
            dryRun = next;
          }),
        ),
        el("div", { cls: "row-wrap" }, ...actionBtns),
      ),
    );
  };

  void ctx.api
    .processDetail(pid)
    .then((detail) => {
      if (closed) return;
      renderDetail(detail);
    })
    .catch((err) => {
      if (closed) return;
      clear(drawer.body);
      drawer.body.appendChild(notice("crit", `Could not load PID ${pid}`, ctx.mask(formatError(err))));
    });

  return drawer;
}
