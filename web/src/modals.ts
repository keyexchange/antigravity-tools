// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Specialized accessible modals: health breakdown, memory guide, protect-mode
// warning, O_TRUNC burst probe viewer, remediation preview, exclusion diff, restore.

import { getChartPalette, mountLineChart, type ChartMarker, type LineChartHandle } from "./charts.js";
import { clear, el, safeHref } from "./dom.js";
import { PRIVACY_EDIT_HINT, fmtBytes, fmtHash, fmtNum, fmtRatio, gradeLabel, maskPath, titleCase } from "./format.js";
import { icon } from "./icons.js";
import { toneForGrade, toneForSeverity } from "./polarity.js";
import type { ViewContext } from "./state.js";
import type {
  AdvisoryItem,
  ExclusionTarget,
  HealthInfo,
  ProbeLogResponse,
  QuarantineItem,
  RemediateKind,
  RemediateResponse,
  Tone,
  UpdateComponentResponse,
  UpdateOutcome,
  VersionItem,
} from "./types.js";
import {
  adminButton,
  codeBlock,
  emptyState,
  formatError,
  kvGrid,
  loadingState,
  notice,
  openConfirmModal,
  openModal,
  pill,
  toggleSwitch,
  type ModalHandle,
} from "./ui.js";

export function openHealthBreakdownModal(
  health: HealthInfo,
  maskFn: (text: string) => string = (s) => s,
): ModalHandle {
  const gradeTone = toneForGrade(health.grade);
  const penaltySum = health.factors.reduce((acc, f) => acc + Math.abs(f.penalty), 0);

  const summary = el(
    "div",
    { cls: "row-between" },
    el(
      "div",
      { cls: "row" },
      el("span", { cls: "kpi-val", text: `${health.score} / 100` }),
      pill(gradeLabel(health.grade), gradeTone),
    ),
    el("span", { cls: "small muted mono", text: `Base 100 · -${penaltySum} pts deducted` }),
  );

  const content =
    health.factors.length === 0
      ? emptyState("No active penalties", "Every tracked health indicator is within normal bounds.", "check")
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
                el("th", { text: "Factor" }),
                el("th", { text: "Category" }),
                el("th", { text: "Severity" }),
                el("th", { cls: "is-num", text: "Penalty" }),
                el("th", { text: "Detail" }),
              ),
            ),
            el(
              "tbody",
              undefined,
              ...health.factors.map((f) =>
                el(
                  "tr",
                  undefined,
                  el("td", { cls: "is-primary", text: f.label }),
                  el("td", { text: titleCase(f.category) }),
                  el("td", undefined, pill(titleCase(f.severity), toneForSeverity(f.severity), { small: true })),
                  el("td", { cls: "is-num", text: `-${Math.abs(f.penalty)}` }),
                  el("td", { cls: "small", text: maskFn(f.detail) }),
                ),
              ),
            ),
          ),
        );

  const handle = openModal({
    title: "Health score breakdown",
    size: "lg",
    body: [
      summary,
      el("p", {
        cls: "xsmall muted",
        text: "Deterministic score starting at 100 with capped integer penalties clamped to 0–100. Grades: 85+ Healthy, 65–84 Watch, 40–64 Degraded, below 40 Critical.",
        styles: { margin: "0" },
      }),
      content,
    ],
  });
  handle.footer.appendChild(
    el("button", {
      cls: "btn btn-sm btn-primary",
      text: "Close",
      attrs: { type: "button" },
      on: { click: () => handle.close() },
    }),
  );
  return handle;
}

export function openMemoryGuideModal(): ModalHandle {
  const items: ReadonlyArray<readonly [string, string]> = [
    [
      "Physical footprint",
      "The best measure of real RAM pressure on macOS. Counts private dirty memory, compressed pages charged to the process, and IOKit allocations—excluding shared read-only libraries.",
    ],
    [
      "Resident set size (RSS)",
      "Pages currently mapped in physical RAM, including shared frameworks counted across multiple helper processes. Summing RSS across processes overstates real RAM usage.",
    ],
    [
      "Swap & swap-outs",
      "Anonymous memory pushed out to SSD-backed swapfiles when RAM and the compressor fill up. Sustained swap-outs consume real NAND endurance and cause UI stalls.",
    ],
    [
      "Virtual address space (VSZ)",
      "Uncommitted 64-bit address reservations, often 400 GB to 1.8 TB for V8, Electron, and Chromium pointer-compression cages and guard regions. High VSZ alone does NOT consume RAM or SSD space.",
    ],
  ];
  const handle = openModal({
    title: "Memory terms: footprint vs. RSS vs. virtual size",
    size: "md",
    body: items.map(([term, desc]) =>
      el(
        "div",
        { cls: "advisory-card" },
        el("strong", { cls: "small", text: term }),
        el("div", { cls: "small muted", text: desc }),
      ),
    ),
  });
  handle.footer.appendChild(
    el("button", {
      cls: "btn btn-sm btn-primary",
      text: "Got it",
      attrs: { type: "button" },
      on: { click: () => handle.close() },
    }),
  );
  return handle;
}

export function openProtectModeModal(onApprove: () => Promise<void>): ModalHandle {
  return openConfirmModal({
    title: "Enable Protect mode?",
    message:
      "In Protect mode, Antigravity Guard can automatically run each enabled rule's configured action (lower priority, pause, or graceful stop) on non-protected, user-owned processes once a threshold stays breached for its sustain window.",
    detail: notice(
      "warn",
      "Safety interlocks stay enforced",
      "PID 0/1, this monitor, other users' processes, and protected system processes are never signaled. Every action is written to the SHA-256 audit ledger. Consider testing in Dry-Run mode first.",
    ),
    approveLabel: "Enable Protect mode",
    danger: true,
    onApprove,
  });
}

export function openProbeLogModal(ctx: ViewContext, initialPath: string): ModalHandle {
  const masked = ctx.state.prefs.privacyMask;
  const realPath = initialPath;
  let closed = false;
  let chartHandle: LineChartHandle | null = null;

  const pathInput = el("input", {
    cls: "input mono",
    attrs: {
      type: "text",
      readonly: masked,
      "aria-label": "Log file path",
      placeholder: "Path inside a configured Gemini root",
    },
  });
  pathInput.readOnly = masked;
  pathInput.value = masked ? (initialPath ? maskPath(initialPath, true) : "") : initialPath;

  const durInput = el("input", {
    cls: "input input-sm input-num",
    attrs: { type: "number", min: 200, max: 10000, step: 100, "aria-label": "Duration in milliseconds" },
  });
  durInput.value = String(3000);

  const intInput = el("input", {
    cls: "input input-sm input-num",
    attrs: { type: "number", min: 5, max: 200, step: 5, "aria-label": "Sample interval in milliseconds" },
  });
  intInput.value = String(20);

  const resultSlot = el("div", { cls: "stack-sm" });
  resultSlot.appendChild(
    emptyState(
      "Ready to sample",
      "Samples file size and inode at high frequency to detect O_TRUNC drops to zero and full-file rewrite amplification.",
      "activity",
    ),
  );

  const renderProbe = (res: ProbeLogResponse): void => {
    chartHandle?.destroy();
    chartHandle = null;
    clear(resultSlot);
    const pal = getChartPalette();
    const verdictTone = toneForSeverity(res.verdict);
    const markers: ChartMarker[] = [];
    res.samples.forEach((s, idx) => {
      if (s.truncated || (idx > 0 && s.size_bytes === 0 && res.samples[idx - 1].size_bytes > 0)) {
        markers.push({ index: idx, color: pal.crit, label: s.size_bytes === 0 ? "Drop to 0 B (O_TRUNC)" : "Truncation detected" });
      }
    });

    const chartBox = el("div", { cls: "chart-box" });
    resultSlot.appendChild(
      notice(verdictTone, `Verdict: ${titleCase(res.verdict)}`, ctx.mask(res.summary)),
    );
    resultSlot.appendChild(
      kvGrid([
        { key: "Samples", val: fmtNum(res.sample_count), mono: true },
        { key: "Initial → Final", val: `${fmtBytes(res.initial_bytes)} → ${fmtBytes(res.final_bytes)}`, mono: true },
        { key: "Net delta", val: fmtBytes(res.net_delta_bytes), mono: true },
        {
          key: "Truncations / 0-drops",
          val: `${res.truncation_count} / ${res.zero_drop_count}`,
          tone: res.truncation_count > 0 || res.zero_drop_count > 0 ? "crit" : "good",
          mono: true,
        },
        { key: "Inode changed", val: res.inode_changed ? "Yes" : "No", tone: res.inode_changed ? "warn" : "neutral" },
        {
          key: "Empirical WAF",
          val: fmtRatio(res.empirical_waf),
          tone: res.empirical_waf === null ? "neutral" : res.empirical_waf >= 10 ? "crit" : res.empirical_waf >= 3 ? "warn" : "good",
          mono: true,
        },
        { key: "Agy physical delta", val: fmtBytes(res.agy_phys_write_delta_bytes), mono: true },
        { key: "Agy logical delta", val: fmtBytes(res.agy_logical_write_delta_bytes), mono: true },
      ]),
    );
    resultSlot.appendChild(chartBox);
    chartHandle = mountLineChart(chartBox, {
      labels: res.samples.map((s) => `${Math.round(s.elapsed_ms)} ms`),
      series: [
        {
          label: "File size",
          color: pal.accent,
          points: res.samples.map((s) => s.size_bytes),
          fill: true,
        },
      ],
      markers,
      smooth: false,
      formatY: (v) => fmtBytes(v, 1),
      ariaLabel: "Task log burst probe file size over time",
    });
  };

  const runBtn = adminButton(ctx.isAdmin(), "Run burst probe", {
    cls: "btn btn-sm btn-primary",
    iconName: "activity",
    onClick: async () => {
      const targetPath = (masked ? realPath : pathInput.value).trim();
      if (!targetPath) {
        clear(resultSlot);
        resultSlot.appendChild(
          notice("warn", "Log path required", "Enter a task log path inside a configured Gemini root."),
        );
        return;
      }
      const dur = Math.min(10000, Math.max(200, Number.parseInt(durInput.value, 10) || 3000));
      const interval = Math.min(200, Math.max(5, Number.parseInt(intInput.value, 10) || 20));
      runBtn.disabled = true;
      clear(resultSlot);
      resultSlot.appendChild(loadingState(`Sampling ${maskPath(targetPath, masked)} for ${dur} ms...`));
      try {
        const res = await ctx.api.probeLog(targetPath, dur, interval);
        if (closed) return;
        renderProbe(res);
      } catch (err) {
        if (closed) return;
        clear(resultSlot);
        resultSlot.appendChild(notice("crit", "Probe failed", ctx.mask(formatError(err))));
      } finally {
        if (!closed) runBtn.disabled = !ctx.isAdmin();
      }
    },
  });

  const handle = openModal({
    title: "O_TRUNC burst probe",
    size: "lg",
    body: [
      el(
        "div",
        { cls: "field" },
        el("label", { cls: "field-label", text: "Target task log path" }),
        pathInput,
        masked ? el("span", { cls: "field-hint", text: PRIVACY_EDIT_HINT }) : null,
      ),
      el(
        "div",
        { cls: "row-wrap" },
        el("label", { cls: "row small" }, "Duration (ms)", durInput),
        el("label", { cls: "row small" }, "Interval (ms)", intInput),
        runBtn,
      ),
      resultSlot,
    ],
    onClose: () => {
      closed = true;
      chartHandle?.destroy();
      chartHandle = null;
    },
  });
  handle.footer.appendChild(
    el("button", {
      cls: "btn btn-sm",
      text: "Close",
      attrs: { type: "button" },
      on: { click: () => handle.close() },
    }),
  );
  return handle;
}

export function openRemediationModal(
  ctx: ViewContext,
  opts: {
    kind: RemediateKind;
    paths: string[];
    title: string;
    onDone?: () => void | Promise<void>;
  },
): ModalHandle {
  const masked = ctx.state.prefs.privacyMask;
  let closed = false;
  let compress = true;
  const reasonInput = el("input", {
    cls: "input",
    attrs: { type: "text", placeholder: "Optional reason recorded in audit log", maxlength: 500 },
  });
  const previewSlot = el("div", { cls: "stack-sm" }, loadingState("Running dry-run preview..."));
  const errorSlot = el("div");

  const applyBtn = adminButton(ctx.isAdmin(), "Quarantine files", {
    cls: "btn btn-sm btn-danger",
    iconName: "trash",
    disabled: true,
    disabledReason: "Waiting for dry-run preview",
    onClick: async () => {
      clear(errorSlot);
      applyBtn.disabled = true;
      try {
        const res = await ctx.api.remediate({
          kind: opts.kind,
          paths: opts.paths,
          compress,
          dry_run: false,
          reason: reasonInput.value.trim(),
        });
        if (closed) return;
        const okCount = res.results.filter((r) => r.ok).length;
        ctx.toast({
          title: `Quarantined ${okCount} of ${res.results.length} item(s)`,
          message: `Reclaimed ${fmtBytes(res.total_reclaimed_bytes)} · recoverable from Guardrails.`,
          tone: okCount === res.results.length ? "good" : "warn",
          actionLabel: "View quarantine",
          onAction: () => ctx.navigate("guardrails"),
        });
        handle.close();
        await opts.onDone?.();
      } catch (err) {
        if (closed) return;
        applyBtn.disabled = false;
        errorSlot.appendChild(notice("crit", "Quarantine failed", ctx.mask(formatError(err))));
      }
    },
  });

  const renderPreview = (res: RemediateResponse): void => {
    clear(previewSlot);
    const eligibleCount = res.results.filter((r) => r.ok).length;
    previewSlot.appendChild(
      notice(
        eligibleCount > 0 ? "info" : "warn",
        `Dry-run preview: ${eligibleCount} of ${res.results.length} eligible`,
        `Estimated space reclaimed: ${fmtBytes(res.total_reclaimed_bytes)}. Files are moved into quarantine with SHA-256 receipts so you can restore them.`,
      ),
    );
    previewSlot.appendChild(
      el(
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
              el("th", { text: "Path" }),
              el("th", { cls: "is-num", text: "Size" }),
              el("th", { text: "Outcome" }),
              el("th", { text: "Note" }),
            ),
          ),
          el(
            "tbody",
            undefined,
            ...res.results.map((r) =>
              el(
                "tr",
                undefined,
                el("td", { cls: "mono xsmall break-all", text: maskPath(r.path, masked) }),
                el("td", { cls: "is-num", text: fmtBytes(r.original_bytes) }),
                el("td", undefined, pill(titleCase(r.outcome), toneForSeverity(r.outcome), { small: true })),
                el("td", { cls: "small", text: ctx.mask(r.message) }),
              ),
            ),
          ),
        ),
      ),
    );
    applyBtn.disabled = !ctx.isAdmin() || eligibleCount === 0;
    if (eligibleCount > 0 && ctx.isAdmin()) applyBtn.title = "";
  };

  const handle = openModal({
    title: opts.title,
    size: "lg",
    body: [
      previewSlot,
      errorSlot,
      el(
        "div",
        { cls: "row-between" },
        toggleSwitch(compress, "Compress archived copy with gzip", (next) => {
          compress = next;
        }),
      ),
      el("div", { cls: "field" }, el("label", { cls: "field-label", text: "Audit reason" }), reasonInput),
    ],
    onClose: () => {
      closed = true;
    },
  });
  handle.footer.appendChild(
    el("button", {
      cls: "btn btn-sm",
      text: "Cancel",
      attrs: { type: "button" },
      on: { click: () => handle.close() },
    }),
  );
  handle.footer.appendChild(applyBtn);

  void ctx.api
    .remediate({ kind: opts.kind, paths: opts.paths, compress, dry_run: true })
    .then((res) => {
      if (closed) return;
      renderPreview(res);
    })
    .catch((err) => {
      if (closed) return;
      clear(previewSlot);
      previewSlot.appendChild(notice("crit", "Dry-run failed", ctx.mask(formatError(err))));
    });

  return handle;
}

export function openExclusionPreviewModal(
  ctx: ViewContext,
  workspacePath: string,
  target: ExclusionTarget,
  onApplied?: () => void | Promise<void>,
): ModalHandle {
  const masked = ctx.state.prefs.privacyMask;
  let closed = false;
  const slot = el("div", { cls: "stack-sm" }, loadingState("Generating dry-run preview..."));
  const errorSlot = el("div");
  const applyBtn = adminButton(ctx.isAdmin(), "Apply exclusions", {
    cls: "btn btn-sm btn-primary",
    disabled: true,
    onClick: async () => {
      clear(errorSlot);
      applyBtn.disabled = true;
      try {
        const res = await ctx.api.applyWorkspaceExclusions(workspacePath, target, false);
        if (closed) return;
        const safeMsg = ctx.mask(res.message);
        ctx.toast({
          title: "Exclusions updated",
          message: res.backup_item_id
            ? `${safeMsg} Backup ID: ${res.backup_item_id}`
            : safeMsg,
          tone: "good",
        });
        handle.close();
        await onApplied?.();
      } catch (err) {
        if (closed) return;
        applyBtn.disabled = false;
        errorSlot.appendChild(notice("crit", "Apply failed", ctx.mask(formatError(err))));
      }
    },
  });

  const handle = openModal({
    title: `Preview exclusions: ${target}`,
    size: "lg",
    body: [slot, errorSlot],
    onClose: () => {
      closed = true;
    },
  });
  handle.footer.appendChild(
    el("button", { cls: "btn btn-sm", text: "Cancel", attrs: { type: "button" }, on: { click: () => handle.close() } }),
  );
  handle.footer.appendChild(applyBtn);

  void ctx.api
    .applyWorkspaceExclusions(workspacePath, target, true)
    .then((res) => {
      if (closed) return;
      clear(slot);
      slot.appendChild(
        notice(
          "info",
          `Target: ${maskPath(res.target_file, masked)}`,
          `${ctx.mask(res.message)} Any existing file is backed up to quarantine before writing.`,
        ),
      );
      if (res.added_patterns.length > 0) {
        slot.appendChild(
          el(
            "div",
            { cls: "chip-row" },
            ...res.added_patterns.map((p) => pill(`+ ${p}`, "good", { small: true })),
          ),
        );
      }
      slot.appendChild(codeBlock(res.preview_text || "No changes needed."));
      applyBtn.disabled = !ctx.isAdmin() || !res.ok;
    })
    .catch((err) => {
      if (closed) return;
      clear(slot);
      slot.appendChild(notice("crit", "Preview failed", ctx.mask(formatError(err))));
    });

  return handle;
}

export function openRestoreModal(
  ctx: ViewContext,
  item: QuarantineItem,
  onRestored?: () => void | Promise<void>,
): ModalHandle {
  const masked = ctx.state.prefs.privacyMask;
  let closed = false;
  const slot = el("div", { cls: "stack-sm" }, loadingState("Checking SHA-256 and target path..."));
  const errorSlot = el("div");
  const restoreBtn = adminButton(ctx.isAdmin(), "Restore file", {
    cls: "btn btn-sm btn-primary",
    iconName: "undo",
    disabled: true,
    onClick: async () => {
      clear(errorSlot);
      restoreBtn.disabled = true;
      try {
        const res = await ctx.api.restoreQuarantine(item.item_id, false);
        if (closed) return;
        ctx.toast({
          title: res.ok ? "File restored" : "Restore refused",
          message: ctx.mask(res.message),
          tone: res.ok ? "good" : "warn",
        });
        handle.close();
        await onRestored?.();
      } catch (err) {
        if (closed) return;
        restoreBtn.disabled = false;
        errorSlot.appendChild(notice("crit", "Restore failed", ctx.mask(formatError(err))));
      }
    },
  });

  const handle = openModal({
    title: "Restore quarantined file",
    size: "md",
    body: [
      kvGrid([
        { key: "Item ID", val: item.item_id, mono: true },
        { key: "Original size", val: fmtBytes(item.original_bytes), mono: true },
        { key: "SHA-256", val: fmtHash(item.sha256_hex, 16), mono: true, title: item.sha256_hex },
        { key: "Destination", val: maskPath(item.original_path, masked), mono: true },
      ]),
      slot,
      errorSlot,
    ],
    onClose: () => {
      closed = true;
    },
  });
  handle.footer.appendChild(
    el("button", { cls: "btn btn-sm", text: "Cancel", attrs: { type: "button" }, on: { click: () => handle.close() } }),
  );
  handle.footer.appendChild(restoreBtn);

  void ctx.api
    .restoreQuarantine(item.item_id, true)
    .then((res) => {
      if (closed) return;
      clear(slot);
      slot.appendChild(
        notice(
          res.ok && res.sha256_verified ? "good" : "warn",
          res.sha256_verified ? "SHA-256 verified (dry run)" : "Dry-run check",
          ctx.mask(res.message),
        ),
      );
      restoreBtn.disabled = !ctx.isAdmin() || !res.ok;
    })
    .catch((err) => {
      if (closed) return;
      clear(slot);
      slot.appendChild(notice("crit", "Dry-run failed", ctx.mask(formatError(err))));
    });

  return handle;
}

function updateOutcomeMeta(
  res: UpdateComponentResponse,
  wasVulnerable: boolean,
): { tone: Tone; title: string } {
  if (res.outcome === "up_to_date") {
    if (res.rescan_recommended || res.new_version === null) {
      return { tone: "warn", title: "Rescan to verify version" };
    }
    return wasVulnerable
      ? { tone: "warn", title: "No newer version installed" }
      : { tone: "good", title: "Already up to date" };
  }
  const map: Record<Exclude<UpdateOutcome, "up_to_date">, { tone: Tone; title: string }> = {
    dry_run: {
      tone: res.supported ? "info" : "warn",
      title: res.supported ? "Dry-run preview" : "Manual update required",
    },
    updated: { tone: "good", title: "Component updated" },
    opened_app: { tone: "info", title: "Application opened" },
    manual_required: { tone: "warn", title: "Manual update required" },
    failed: { tone: "crit", title: "Update failed" },
    timeout: { tone: "crit", title: "Update timed out" },
  };
  return map[res.outcome];
}

function formatCommandDisplay(argv: readonly string[]): string {
  return argv.map((arg) => (arg.includes(" ") ? `"${arg}"` : arg)).join(" ");
}

export function openComponentUpdateModal(
  ctx: ViewContext,
  item: VersionItem,
  advisories: readonly AdvisoryItem[],
  onRescan?: () => void | Promise<void>,
): ModalHandle {
  const masked = ctx.state.prefs.privacyMask;
  const isAdmin = ctx.isAdmin();
  let closed = false;
  let busy = false;
  let lastMethod: UpdateComponentResponse["method"] = "manual_only";

  const linked = advisories.filter((a) => item.advisory_ids.includes(a.id));
  const summaryGrid = kvGrid([
    { key: "Component", val: item.display_name },
    { key: "Installed", val: item.installed ? (item.version ?? "Unknown") : "Not installed", mono: true },
    {
      key: "Fixed in",
      val: item.fixed_version ?? (item.status === "vulnerable" ? "No fix listed" : "—"),
      mono: true,
    },
    {
      key: "Status",
      val: item.status === "not_installed" ? "Not installed" : titleCase(item.status),
      tone: toneForSeverity(item.status),
    },
    { key: "Path", val: maskPath(item.path, masked), mono: true },
  ]);

  const advisoriesNode =
    linked.length === 0
      ? null
      : el(
          "div",
          { cls: "stack-xs" },
          ...linked.map((adv) =>
            el(
              "div",
              { cls: "advisory-card" },
              el(
                "div",
                { cls: "row-between" },
                el("strong", { cls: "small", text: adv.title }),
                pill(titleCase(adv.severity), toneForSeverity(adv.severity), { small: true }),
              ),
              el("div", { cls: "small muted", text: adv.summary }),
              el("div", { cls: "xsmall", text: `Remediation: ${adv.remediation}` }),
            ),
          ),
        );

  const planSlot = el("div", { cls: "stack-sm" });
  const errorSlot = el("div");

  const closeBtn = el("button", {
    cls: "btn btn-sm",
    text: "Close",
    attrs: { type: "button" },
    on: { click: () => handle.close() },
  });

  const handle = openModal({
    title: `Update ${item.display_name}`,
    size: "lg",
    body: [summaryGrid, advisoriesNode, planSlot, errorSlot],
    onClose: () => {
      closed = true;
    },
  });

  const setFooter = (...extras: HTMLElement[]): void => {
    handle.footer.replaceChildren(closeBtn, ...extras);
  };

  const makeRescanBtn = (): HTMLButtonElement =>
    adminButton(isAdmin, "Rescan now", {
      cls: "btn btn-sm",
      iconName: "refresh",
      disabled: busy,
      onClick: async () => {
        busy = true;
        handle.close();
        await onRescan?.();
      },
    });

  const executeUpdate = async (): Promise<void> => {
    busy = true;
    clear(errorSlot);
    clear(planSlot);
    planSlot.appendChild(
      loadingState(
        lastMethod === "open_app"
          ? `Opening ${item.display_name}...`
          : `Running updater for ${item.display_name} (up to 2 minutes)...`,
      ),
    );
    setFooter();
    try {
      const res = await ctx.api.updateComponent({ component: item.component, dry_run: false });
      if (closed) return;
      busy = false;
      renderResult(res);
      const meta = updateOutcomeMeta(res, item.status === "vulnerable");
      ctx.toast({ title: meta.title, message: ctx.mask(res.message), tone: meta.tone });
      if (res.outcome === "updated" || res.outcome === "up_to_date") {
        await ctx.refreshView("antigravity");
      }
    } catch (err) {
      if (closed) return;
      busy = false;
      clear(planSlot);
      errorSlot.appendChild(notice("crit", "Update request failed", ctx.mask(formatError(err))));
      setFooter(
        makeRescanBtn(),
        adminButton(isAdmin, lastMethod === "open_app" ? "Retry opening app" : "Retry update", {
          cls: "btn btn-sm btn-warn",
          onClick: () => void executeUpdate(),
        }),
      );
    }
  };

  const renderResult = (res: UpdateComponentResponse): void => {
    lastMethod = res.method;
    clear(planSlot);
    clear(errorSlot);
    const meta = updateOutcomeMeta(res, item.status === "vulnerable");
    planSlot.appendChild(notice(meta.tone, meta.title, ctx.mask(res.message)));

    if (res.warning) {
      planSlot.appendChild(notice("warn", "Important note", ctx.mask(res.warning)));
    }

    if (res.command_display && res.command_display.length > 0) {
      planSlot.appendChild(
        el(
          "div",
          { cls: "stack-xs" },
          el("span", { cls: "field-label", text: "Command" }),
          codeBlock(ctx.mask(formatCommandDisplay(res.command_display))),
        ),
      );
    }

    const facts: Array<{ key: string; val: string; mono?: boolean; tone?: Tone }> = [];
    if (res.exit_code !== null) {
      facts.push({
        key: "Exit status",
        val: String(res.exit_code),
        mono: true,
        tone: res.exit_code === 0 ? "good" : "crit",
      });
    }
    if (res.new_version !== null) {
      facts.push({
        key: "Version",
        val: `${res.installed_version ?? "None"} → ${res.new_version}`,
        mono: true,
        tone: res.new_version !== res.installed_version ? "good" : "neutral",
      });
    }
    if (res.audit_seq !== null) {
      facts.push({ key: "Audit entry", val: `#${res.audit_seq}`, mono: true });
    }
    if (facts.length > 0) {
      planSlot.appendChild(kvGrid(facts));
    }

    if (res.output_excerpt) {
      planSlot.appendChild(
        el(
          "div",
          { cls: "stack-xs" },
          el("span", { cls: "field-label", text: "Updater output" }),
          codeBlock(ctx.mask(res.output_excerpt)),
        ),
      );
    }

    if (res.manual_steps.length > 0) {
      planSlot.appendChild(
        el(
          "div",
          { cls: "stack-xs" },
          el("span", { cls: "field-label", text: "Steps" }),
          el(
            "ol",
            { cls: "stack-xs small muted", styles: { margin: "0", "padding-left": "18px" } },
            ...res.manual_steps.map((step) => el("li", { text: ctx.mask(step) })),
          ),
        ),
      );
    }

    const href = res.docs_url ? safeHref(res.docs_url) : null;
    if (href) {
      planSlot.appendChild(
        el(
          "a",
          {
            cls: "xsmall row",
            styles: { gap: "4px" },
            attrs: { href, target: "_blank", rel: "noopener noreferrer" },
          },
          icon("external", "icon-sm"),
          "Release notes and downloads",
        ),
      );
    }

    if (res.requires_restart_of_pids.length > 0) {
      const pids = res.requires_restart_of_pids;
      planSlot.appendChild(
        el(
          "div",
          { cls: "stack-xs" },
          notice(
            "warn",
            `${pids.length} running daemon(s) need restart`,
            `Older in-memory PIDs (${pids.join(", ")}) keep running the previous binary until cycled.`,
          ),
          adminButton(isAdmin, `Preflight restart (${pids.length})`, {
            cls: "btn btn-xs btn-warn",
            iconName: "refresh",
            onClick: async () => {
              pids.forEach((p) => ctx.state.selectedCyclePids.add(p));
              try {
                ctx.state.cyclePreflight = await ctx.api.cyclePreflight(pids);
                handle.close();
                ctx.navigate("guardrails");
              } catch (err) {
                ctx.toast({ title: "Preflight failed", message: ctx.mask(formatError(err)), tone: "crit" });
              }
            },
          }),
        ),
      );
    }

    const extras: HTMLElement[] = [];
    if (!res.dry_run || !res.supported) {
      extras.push(makeRescanBtn());
    }
    if (res.supported && res.dry_run) {
      const isOpenApp = res.method === "open_app";
      extras.push(
        adminButton(isAdmin, isOpenApp ? "Open app to update" : "Run update", {
          cls: isOpenApp ? "btn btn-sm btn-primary" : "btn btn-sm btn-warn",
          iconName: isOpenApp ? "external" : "download",
          onClick: () => void executeUpdate(),
        }),
      );
    } else if (res.supported && (res.outcome === "failed" || res.outcome === "timeout")) {
      extras.push(
        adminButton(isAdmin, res.method === "open_app" ? "Retry opening app" : "Retry update", {
          cls: "btn btn-sm btn-warn",
          iconName: "refresh",
          onClick: () => void executeUpdate(),
        }),
      );
    }
    setFooter(...extras);
  };

  if (!isAdmin) {
    planSlot.appendChild(
      notice(
        "info",
        "Admin access required",
        "Sign in with the admin token to preview host update commands and run updates.",
      ),
    );
    setFooter(
      adminButton(false, "Run update", {
        cls: "btn btn-sm btn-primary",
      }),
    );
    return handle;
  }

  planSlot.appendChild(loadingState("Checking available updater on this host..."));
  setFooter();

  void ctx.api
    .updateComponent({ component: item.component, dry_run: true })
    .then((res) => {
      if (closed) return;
      renderResult(res);
    })
    .catch((err) => {
      if (closed) return;
      clear(planSlot);
      errorSlot.appendChild(notice("crit", "Dry-run failed", ctx.mask(formatError(err))));
      setFooter(makeRescanBtn());
    });

  return handle;
}
