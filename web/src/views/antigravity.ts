// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 3: Antigravity forensics — versions & live daemons, task logs & O_TRUNC
// burst probe, SQLite/WAL audit + idle churn + quota watch, profiles & duplicates,
// and workspace exclusion auditor.

import { getChartPalette, renderStackedRibbon, renderTreemap } from "../charts.js";
import { el, safeHref } from "../dom.js";
import {
  PRIVACY_EDIT_HINT,
  fmtBytes,
  fmtDateTime,
  fmtDurationSec,
  fmtJson,
  fmtNum,
  fmtPct,
  fmtRatio,
  fmtRelative,
  fmtSigned,
  maskPath,
  titleCase,
} from "../format.js";
import { icon } from "../icons.js";
import {
  openComponentUpdateModal,
  openExclusionPreviewModal,
  openProbeLogModal,
  openRemediationModal,
} from "../modals.js";
import { toneDelta, toneForSeverity, toneLowerIsBetter } from "../polarity.js";
import type { ViewContext } from "../state.js";
import type {
  AdvisoryItem,
  AgySubTab,
  AntigravityReport,
  DaemonItem,
  ExclusionTarget,
  SqliteDbItem,
} from "../types.js";
import {
  adminButton,
  card,
  codeBlock,
  emptyState,
  formatError,
  kpiCard,
  kvGrid,
  loadingState,
  notice,
  pill,
} from "../ui.js";

function daemonStatusLabel(status: DaemonItem["status"]): string {
  switch (status) {
    case "patched":
      return "Patched";
    case "vulnerable_live":
      return "Vulnerable in memory";
    case "stale_binary":
      return "Stale binary";
    case "dead_stale":
      return "Dead descriptor";
    default:
      return "Unknown";
  }
}

function normalizeAdvisories(raw: AntigravityReport["advisories"]): AdvisoryItem[] {
  if (Array.isArray(raw)) return raw;
  return raw?.advisories ?? [];
}

function renderVersionsTab(
  container: HTMLElement,
  ctx: ViewContext,
  rep: AntigravityReport,
  onRescan: () => Promise<void>,
): void {
  const masked = ctx.state.prefs.privacyMask;
  const isAdmin = ctx.isAdmin();
  const advisories = normalizeAdvisories(rep.advisories);

  const versionsBody =
    rep.versions.length === 0
      ? emptyState("No components detected", "Run a scan to inspect local Antigravity installations.")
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
                el("th", { text: "Component" }),
                el("th", { text: "Installed" }),
                el("th", { text: "Fixed in" }),
                el("th", { text: "Status" }),
                el("th", { text: "Path" }),
                el("th", { text: "Updated" }),
                el("th", { text: "Action" }),
              ),
            ),
            el(
              "tbody",
              undefined,
              ...rep.versions.map((v) => {
                const clickable = v.installed && v.status !== "not_installed";
                const openUpdate = (): void => {
                  openComponentUpdateModal(ctx, v, advisories, onRescan);
                };
                const actionLabel =
                  v.status === "vulnerable"
                    ? "Update"
                    : v.status === "patched"
                      ? "Re-check"
                      : "Check update";
                const actionCls =
                  v.status === "vulnerable"
                    ? "btn btn-xs btn-warn"
                    : v.status === "patched"
                      ? "btn btn-xs btn-ghost"
                      : "btn btn-xs";
                const actionCell = clickable
                  ? el("button", {
                      cls: actionCls,
                      text: actionLabel,
                      attrs: { type: "button", "aria-label": `${actionLabel} ${v.display_name}` },
                      on: {
                        click: (ev) => {
                          ev.stopPropagation();
                          openUpdate();
                        },
                      },
                    })
                  : el("span", { cls: "muted", text: "—" });
                return el(
                  "tr",
                  clickable
                    ? {
                        cls: "is-clickable",
                        title: `Click to inspect or update ${v.display_name}`,
                        attrs: {
                          role: "button",
                          tabindex: "0",
                          "aria-label": `Inspect or update ${v.display_name}`,
                        },
                        on: {
                          click: openUpdate,
                          keydown: (ev) => {
                            if (ev.key === "Enter" || ev.key === " ") {
                              ev.preventDefault();
                              openUpdate();
                            }
                          },
                        },
                      }
                    : undefined,
                  el("td", { cls: "is-primary", text: v.display_name }),
                  el("td", { cls: "mono", text: v.installed ? v.version ?? "Unknown" : "Not installed" }),
                  el("td", {
                    cls: "mono",
                    text: v.fixed_version ?? (v.status === "vulnerable" ? "No fix listed" : "—"),
                  }),
                  el(
                    "td",
                    undefined,
                    pill(
                      v.status === "not_installed" ? "Not installed" : titleCase(v.status),
                      toneForSeverity(v.status),
                      { small: true },
                    ),
                  ),
                  el("td", { cls: "mono xsmall muted break-all", text: maskPath(v.path, masked) }),
                  el("td", { cls: "xsmall muted", text: fmtRelative(v.binary_mtime_ms ?? v.installed_at_ms) }),
                  el("td", undefined, actionCell),
                );
              }),
            ),
          ),
        );

  container.appendChild(
    card(
      {
        title: "Installed components",
        subtitle: "Compared against fixed versions from the bundled public advisory catalog. Click any installed component to inspect or update it.",
        iconName: "antigravity",
        flush: rep.versions.length > 0,
      },
      versionsBody,
    ),
  );

  // Live & dead daemon descriptors
  const deadPaths = rep.daemons.filter((d) => !d.alive).map((d) => d.descriptor_path);
  const daemonsBody =
    rep.daemons.length === 0
      ? emptyState("No daemon descriptors found", "No hub descriptor files were found in scanned profiles.")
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
                el("th", { text: "PID" }),
                el("th", { text: "Profile" }),
                el("th", { text: "State" }),
                el("th", { text: "In-memory" }),
                el("th", { text: "On-disk" }),
                el("th", { text: "Status" }),
                el("th", { cls: "is-num", text: "Uptime" }),
                el("th", { cls: "is-num", text: "Phys writes" }),
                el("th", { cls: "is-num", text: "Footprint" }),
                el("th", { text: "Actions" }),
              ),
            ),
            el(
              "tbody",
              undefined,
              ...rep.daemons.map((d) => {
                const actionNode = !d.alive
                  ? adminButton(isAdmin, "Clean stale", {
                      cls: "btn btn-xs",
                      onClick: () =>
                        openRemediationModal(ctx, {
                          kind: "quarantine_stale_daemon",
                          paths: [d.descriptor_path],
                          title: `Quarantine dead descriptor (PID ${d.pid})`,
                          onDone: () => ctx.refreshView("antigravity"),
                        }),
                    })
                  : d.status === "vulnerable_live" || d.status === "stale_binary"
                    ? adminButton(isAdmin, "Preflight cycle", {
                        cls: "btn btn-xs btn-warn",
                        onClick: async () => {
                          ctx.state.selectedCyclePids.add(d.pid);
                          try {
                            ctx.state.cyclePreflight = await ctx.api.cyclePreflight([d.pid]);
                            ctx.navigate("guardrails");
                          } catch (err) {
                            ctx.toast({ title: "Preflight failed", message: formatError(err), tone: "crit" });
                          }
                        },
                      })
                    : el("button", {
                        cls: "btn btn-xs btn-ghost",
                        text: "Inspect",
                        attrs: { type: "button" },
                        on: { click: () => ctx.openProcess(d.pid) },
                      });
                return el(
                  "tr",
                  undefined,
                  el("td", { cls: "mono is-primary", text: String(d.pid) }),
                  el("td", { text: ctx.mask(d.profile) }),
                  el("td", undefined, pill(d.alive ? "Alive" : "Dead", d.alive ? "info" : "neutral", { small: true })),
                  el("td", { cls: "mono", text: d.ls_version ?? "—" }),
                  el("td", { cls: "mono", text: d.disk_version ?? "—" }),
                  el("td", undefined, pill(daemonStatusLabel(d.status), toneForSeverity(d.status), { small: true })),
                  el("td", { cls: "is-num", text: fmtDurationSec(d.elapsed_sec) }),
                  el("td", { cls: "is-num", text: fmtBytes(d.phys_written_bytes) }),
                  el("td", { cls: "is-num", text: fmtBytes(d.footprint_bytes) }),
                  el("td", undefined, actionNode),
                );
              }),
            ),
          ),
        );

  container.appendChild(
    card(
      {
        title: "Daemon descriptors",
        subtitle: "Tracks running language servers against the binary on disk. Descriptor tokens are never read or returned.",
        iconName: "terminal",
        flush: rep.daemons.length > 0,
        actions:
          deadPaths.length > 0
            ? [
                adminButton(isAdmin, `Clean ${deadPaths.length} dead`, {
                  cls: "btn btn-xs",
                  iconName: "trash",
                  onClick: () =>
                    openRemediationModal(ctx, {
                      kind: "quarantine_stale_daemon",
                      paths: deadPaths,
                      title: "Quarantine dead daemon descriptors",
                      onDone: () => ctx.refreshView("antigravity"),
                    }),
                }),
              ]
            : undefined,
      },
      daemonsBody,
    ),
  );

  // Public Advisories
  container.appendChild(
    card(
      {
        title: "Public advisories",
        subtitle: "Known write-amplification and stale-daemon issues tracked by this monitor.",
        iconName: "shield",
      },
      advisories.length === 0
        ? emptyState("No advisories loaded")
        : el(
            "div",
            { cls: "grid-2" },
            ...advisories.map((adv) => {
              const links = adv.references
                .map((raw) => safeHref(raw))
                .filter((u): u is string => u !== null);
              return el(
                "article",
                { cls: "advisory-card" },
                el(
                  "div",
                  { cls: "row-between" },
                  el("strong", { cls: "small", text: adv.title }),
                  pill(titleCase(adv.severity), toneForSeverity(adv.severity), { small: true }),
                ),
                el("div", { cls: "xsmall mono muted", text: `${adv.id} · ${titleCase(adv.category)}` }),
                el("p", { cls: "small muted", text: adv.summary, styles: { margin: "0" } }),
                el("div", { cls: "xsmall", text: `Remediation: ${adv.remediation}` }),
                links.length > 0
                  ? el(
                      "div",
                      { cls: "row-wrap" },
                      ...links.map((href, idx) =>
                        el(
                          "a",
                          {
                            cls: "xsmall row",
                            styles: { gap: "3px" },
                            attrs: { href, target: "_blank", rel: "noopener noreferrer" },
                          },
                          `Reference ${idx + 1}`,
                          icon("external", "icon-sm"),
                        ),
                      ),
                    )
                  : null,
              );
            }),
          ),
    ),
  );
}

function renderLogsTab(container: HTMLElement, ctx: ViewContext, rep: AntigravityReport): void {
  const tl = rep.task_logs;
  const masked = ctx.state.prefs.privacyMask;
  const isAdmin = ctx.isAdmin();
  const filter = ctx.state.logSeverityFilter;

  container.appendChild(
    el(
      "div",
      { cls: "grid-4" },
      kpiCard({
        label: "Task logs",
        readout: fmtNum(tl.total_count),
        bindKey: "task_logs.total_count",
        bindColor: "lower_is_better",
        tone: "info",
        subLeft: `Total ${fmtBytes(tl.total_bytes)}`,
      }),
      kpiCard({
        label: "Oversized (5+ MiB)",
        readout: fmtNum(tl.oversized_count),
        bindKey: "task_logs.oversized_count",
        bindColor: "lower_is_better",
        tone: tl.oversized_count > 0 ? "warn" : "good",
        subLeft: `${tl.critical_count} critical (50+ MiB)`,
      }),
      kpiCard({
        label: "Hot logs",
        readout: fmtNum(tl.hot_count),
        bindKey: "task_logs.hot_count",
        bindColor: "lower_is_better",
        tone: tl.hot_count > 0 ? "warn" : "neutral",
        subLeft: "Modified within 60s",
      }),
      kpiCard({
        label: "Truncation events",
        readout: fmtNum(tl.truncation_events),
        bindKey: "task_logs.truncation_events",
        bindColor: "lower_is_better",
        tone: tl.truncation_events > 0 ? "crit" : "good",
        subLeft: "Observed O_TRUNC shrinks",
      }),
    ),
  );

  const filtered = tl.items.filter((item) => {
    if (filter === "all") return true;
    if (filter === "hot") return item.is_hot;
    return item.severity === filter;
  });

  const selected = Array.from(ctx.state.selectedLogPaths);
  const chips = ["all", "critical", "warning", "watch", "ok", "hot"].map((key) =>
    el("button", {
      cls: filter === key ? "chip is-active" : "chip",
      text: titleCase(key),
      attrs: { type: "button" },
      on: {
        click: () => {
          ctx.state.logSeverityFilter = key;
          ctx.rerender();
        },
      },
    }),
  );

  const tableBody =
    filtered.length === 0
      ? emptyState("No matching task logs", "Try another severity filter or run a fresh scan.")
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
                el("th", { text: "" }),
                el("th", { text: "Log file" }),
                el("th", { text: "Flags" }),
                el("th", { cls: "is-num", text: "Size" }),
                el("th", { cls: "is-num", text: "Est. rewrite" }),
                el("th", { cls: "is-num", text: "Truncs" }),
                el("th", { text: "Modified" }),
                el("th", { text: "Actions" }),
              ),
            ),
            el(
              "tbody",
              undefined,
              ...filtered.map((item) => {
                const cb = el("input", {
                  attrs: {
                    type: "checkbox",
                    disabled: item.is_hot || !isAdmin,
                    "aria-label": `Select ${item.filename}`,
                  },
                  on: {
                    change: (_ev, target) => {
                      if (target.checked) ctx.state.selectedLogPaths.add(item.path);
                      else ctx.state.selectedLogPaths.delete(item.path);
                      ctx.rerender();
                    },
                  },
                });
                cb.checked = ctx.state.selectedLogPaths.has(item.path);
                return el(
                  "tr",
                  undefined,
                  el("td", undefined, cb),
                  el(
                    "td",
                    undefined,
                    el("div", { cls: "mono is-primary small", text: item.filename }),
                    el("div", { cls: "mono xsmall muted truncate", text: maskPath(item.path, masked), title: maskPath(item.path, masked) }),
                  ),
                  el(
                    "td",
                    undefined,
                    el(
                      "div",
                      { cls: "row-wrap", styles: { gap: "4px" } },
                      pill(titleCase(item.severity), toneForSeverity(item.severity), { small: true }),
                      item.is_hot ? pill("Hot", "warn", { small: true }) : null,
                      item.is_duplicate ? pill("Duplicate", "neutral", { small: true }) : null,
                      item.single_line_hazard ? pill("Long line", "warn", { small: true }) : null,
                    ),
                  ),
                  el("td", { cls: "is-num", text: fmtBytes(item.size_bytes) }),
                  el("td", {
                    cls: "is-num",
                    text: item.est_rewrite_gib_per_hr !== null ? `${item.est_rewrite_gib_per_hr.toFixed(1)} GiB/h` : "—",
                  }),
                  el("td", { cls: "is-num", text: String(item.truncation_count) }),
                  el("td", { cls: "xsmall muted", text: fmtRelative(item.mtime_ms) }),
                  el(
                    "td",
                    undefined,
                    el(
                      "div",
                      { cls: "row" },
                      adminButton(isAdmin, "Probe", {
                        cls: "btn btn-xs",
                        onClick: () => openProbeLogModal(ctx, item.path),
                      }),
                      adminButton(isAdmin, "Quarantine", {
                        cls: "btn btn-xs btn-danger",
                        disabled: item.is_hot,
                        disabledReason: "Active log modified within 60s cannot be quarantined",
                        onClick: () =>
                          openRemediationModal(ctx, {
                            kind: "quarantine_task_log",
                            paths: [item.path],
                            title: `Quarantine ${item.filename}`,
                            onDone: () => ctx.refreshView("antigravity"),
                          }),
                      }),
                    ),
                  ),
                );
              }),
            ),
          ),
        );

  container.appendChild(
    card(
      {
        title: "Task logs & rewrite probe",
        subtitle: "Quarantine always opens a dry-run preview first and refuses active logs modified within 60 seconds.",
        iconName: "activity",
        actions: [
          adminButton(isAdmin, "Run burst probe", {
            cls: "btn btn-sm",
            iconName: "activity",
            onClick: () => openProbeLogModal(ctx, tl.items[0]?.path ?? ""),
          }),
          adminButton(isAdmin, `Quarantine selected (${selected.length})`, {
            cls: "btn btn-sm btn-danger",
            iconName: "trash",
            disabled: selected.length === 0,
            disabledReason: "Select one or more inactive logs first",
            onClick: () =>
              openRemediationModal(ctx, {
                kind: "quarantine_task_log",
                paths: selected,
                title: `Quarantine ${selected.length} task log(s)`,
                onDone: async () => {
                  ctx.state.selectedLogPaths.clear();
                  await ctx.refreshView("antigravity");
                },
              }),
          }),
        ],
      },
      el("div", { cls: "chip-row" }, ...chips),
      tableBody,
    ),
  );
}

function renderSqliteTab(container: HTMLElement, ctx: ViewContext, rep: AntigravityReport): void {
  const sq = rep.sqlite_audit;
  const pal = getChartPalette();
  const masked = ctx.state.prefs.privacyMask;

  container.appendChild(
    el(
      "div",
      { cls: "grid-4" },
      kpiCard({
        label: "Databases inspected",
        readout: fmtNum(sq.total_count),
        bindKey: "sqlite.total_count",
        bindColor: "lower_is_better",
        tone: "info",
        subLeft: `Total ${fmtBytes(sq.total_bytes)}`,
      }),
      kpiCard({
        label: "Total WAL",
        readout: fmtBytes(sq.total_wal_bytes),
        bindKey: "sqlite.total_wal_bytes",
        bindColor: "lower_is_better",
        tone: toneLowerIsBetter(sq.max_wal_ratio, 10, 100),
        subLeft: `Max ratio ${fmtRatio(sq.max_wal_ratio)}`,
      }),
      kpiCard({
        label: "Freelist bloat",
        readout: fmtBytes(sq.total_freelist_bytes),
        bindKey: "sqlite.freelist_pct",
        bindColor: "lower_is_better",
        tone: toneLowerIsBetter(sq.freelist_pct, 25, 50),
        subLeft: `${fmtPct(sq.freelist_pct)} of DB bytes`,
      }),
      kpiCard({
        label: "32 KiB page DBs",
        readout: fmtNum(sq.page_size_32k_count),
        bindKey: "sqlite.page_size_32k_count",
        bindColor: "lower_is_better",
        tone: sq.page_size_32k_count > 0 ? "warn" : "good",
        subLeft: `${sq.high_wal_count} high-WAL DB(s)`,
      }),
    ),
  );

  // Page size stacked ribbon
  const pageEntries = Object.entries(sq.page_size_counts).sort((a, b) => Number(a[0]) - Number(b[0]));
  const pageSegments = pageEntries.map(([sz, cnt], idx) => ({
    label: `${fmtBytes(Number(sz), 0)} pages`,
    amount: cnt,
    color: Number(sz) === 4096 ? pal.good : Number(sz) >= 32768 ? pal.warn : pal.series[idx % pal.series.length],
    formatted: `${cnt} DBs`,
  }));

  container.appendChild(
    card(
      {
        title: "Page-size distribution",
        subtitle: "Read from the 100-byte SQLite header with zero locks. 4 KiB matches NVMe/APFS/ext4 blocks; 32 KiB amplifies small updates.",
        iconName: "database",
      },
      pageSegments.length > 0 ? renderStackedRibbon(pageSegments) : emptyState("No SQLite headers read yet"),
    ),
  );

  // Idle churn & Quota watch
  const ic = rep.idle_churn;
  const qw = rep.quota_watch;
  const idleCard = card(
    {
      title: "Idle churn & annotation backlog",
      subtitle: "Tracks summary DB, protobuf, and annotation writes when no task log is active.",
      iconName: "activity",
      actions: [pill(ic.detected ? "Churn detected" : "Quiet", ic.detected ? "warn" : "good", { small: true })],
    },
    kvGrid([
      { key: "Unannotated gap", val: fmtNum(ic.unannotated_backlog), tone: ic.unannotated_backlog > 50 ? "warn" : "neutral", mono: true },
      { key: "Summary WAL", val: fmtBytes(ic.summary_wal_bytes), mono: true },
      { key: "Summary WAL delta", val: fmtBytes(ic.summary_wal_delta_bytes), mono: true },
      { key: "Summary DB mtime", val: fmtRelative(ic.summary_db_mtime_ms) },
      { key: "Proto size", val: fmtBytes(ic.proto_bytes), mono: true },
      { key: "Proto mtime", val: fmtRelative(ic.proto_mtime_ms) },
      { key: "Recent annotations", val: fmtNum(ic.recent_annotation_updates), mono: true },
      { key: "Active task logs", val: fmtNum(ic.active_task_logs), mono: true },
    ]),
    ic.note ? el("div", { cls: "xsmall muted", text: ctx.mask(ic.note) }) : null,
  );

  const quotaCard = card(
    {
      title: "Quota watch",
      subtitle: "Optional local quota cache monitor for spotting idle drops.",
      iconName: "zap",
      actions: [
        pill(
          !qw.configured ? "Not configured" : qw.idle_drop_detected ? "Idle drop" : qw.available ? "Watching" : "Unavailable",
          !qw.configured ? "neutral" : qw.idle_drop_detected ? "warn" : qw.available ? "good" : "neutral",
          { small: true },
        ),
      ],
    },
    !qw.configured
      ? emptyState("Not configured", "Set an optional quota cache path in Storage & Settings to track idle deltas.")
      : !qw.available
        ? emptyState("Cache unavailable", qw.note ? ctx.mask(qw.note) : "Configured quota cache file could not be read.")
        : el(
            "div",
            { cls: "stack-sm" },
            qw.idle_drop_detected ? notice("warn", "Idle quota drop detected", qw.note ? ctx.mask(qw.note) : "Quota fell while no task logs were active.") : null,
            el("div", { cls: "xsmall muted mono", text: `${maskPath(qw.source_path, masked)} · updated ${fmtRelative(qw.last_updated_ms)}` }),
            ...qw.buckets.map((b) =>
              el(
                "div",
                { cls: "row-between small" },
                el("span", { text: b.name }),
                el(
                  "div",
                  { cls: "row" },
                  el("span", { cls: "mono", text: fmtPct(b.remaining_pct) }),
                  b.delta_pct !== null ? pill(fmtSigned(b.delta_pct, 2, "%"), toneDelta(b.delta_pct), { small: true }) : null,
                  b.reset_hint ? el("span", { cls: "xsmall muted", text: b.reset_hint }) : null,
                ),
              ),
            ),
          ),
  );

  container.appendChild(el("div", { cls: "grid-2" }, idleCard, quotaCard));

  // Sortable SQLite table
  const sort = ctx.state.sqliteSort;
  const sorted = [...sq.items].sort((a: SqliteDbItem, b: SqliteDbItem) => {
    const diff = a[sort.key] - b[sort.key];
    return sort.order === "asc" ? diff : -diff;
  });

  const sortTh = (label: string, key: typeof sort.key): HTMLElement =>
    el("th", {
      cls: `is-num is-sortable${sort.key === key ? " is-sorted" : ""}`,
      text: sort.key === key ? `${label} ${sort.order === "asc" ? "↑" : "↓"}` : label,
      on: {
        click: () => {
          if (sort.key === key) sort.order = sort.order === "asc" ? "desc" : "asc";
          else {
            sort.key = key;
            sort.order = "desc";
          }
          ctx.rerender();
        },
      },
    });

  container.appendChild(
    card(
      {
        title: "Largest & churning databases",
        subtitle: "Click numeric column headers to sort.",
        iconName: "database",
        flush: sorted.length > 0,
      },
      sorted.length === 0
        ? emptyState("No SQLite databases found")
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
                  el("th", { text: "Database" }),
                  el("th", { text: "Profile" }),
                  sortTh("Page", "page_size"),
                  sortTh("DB size", "db_bytes"),
                  sortTh("WAL", "wal_bytes"),
                  sortTh("WAL / DB", "wal_to_db_ratio"),
                  sortTh("Freelist", "freelist_bytes"),
                  el("th", { text: "Flags" }),
                ),
              ),
              el(
                "tbody",
                undefined,
                ...sorted.map((db) =>
                  el(
                    "tr",
                    undefined,
                    el("td", { cls: "mono is-primary small", text: db.filename, title: maskPath(db.path, masked) }),
                    el("td", { text: ctx.mask(db.profile) }),
                    el("td", { cls: "is-num", text: fmtBytes(db.page_size, 0) }),
                    el("td", { cls: "is-num", text: fmtBytes(db.db_bytes) }),
                    el("td", { cls: "is-num", text: fmtBytes(db.wal_bytes) }),
                    el("td", { cls: "is-num", text: fmtRatio(db.wal_to_db_ratio) }),
                    el("td", { cls: "is-num", text: `${fmtBytes(db.freelist_bytes)} (${fmtPct(db.freelist_pct, 0)})` }),
                    el(
                      "td",
                      undefined,
                      el(
                        "div",
                        { cls: "row-wrap", styles: { gap: "4px" } },
                        db.is_summary_db ? pill("Summary DB", "info", { small: true }) : null,
                        db.is_clone_suspect ? pill("Clone suspect", "warn", { small: true }) : null,
                        db.page_size >= 32768 ? pill("32 KiB", "warn", { small: true }) : null,
                        pill(titleCase(db.severity), toneForSeverity(db.severity), { small: true }),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
    ),
  );
}

function renderProfilesTab(container: HTMLElement, ctx: ViewContext, rep: AntigravityReport): void {
  const pal = getChartPalette();
  const masked = ctx.state.prefs.privacyMask;
  const isAdmin = ctx.isAdmin();

  container.appendChild(
    card(
      {
        title: "Profile storage map",
        subtitle: "Proportional footprint across scanned Antigravity and Gemini directories.",
        iconName: "folder",
      },
      rep.profiles.length === 0
        ? emptyState("No profiles found")
        : renderTreemap(
            rep.profiles.map((p, idx) => ({
              label: ctx.mask(p.profile),
              amount: p.total_bytes,
              formatted: `${fmtBytes(p.total_bytes)}${p.size_estimated ? " ~" : ""}`,
              sub: `${p.brain_count} brains · ${p.annotation_count} annotated · ${p.db_count} DBs · ${p.task_log_count} logs`,
              color: pal.series[idx % pal.series.length],
            })),
          ),
    ),
  );

  // Duplicates
  const dup = rep.duplicates;
  container.appendChild(
    card(
      {
        title: "Cross-profile duplicate conversations",
        subtitle: `${dup.duplicate_conversation_count} duplicate(s) · est. ${fmtBytes(dup.duplicate_bytes_est)} reclaimable`,
        iconName: "layers",
        flush: dup.items.length > 0,
      },
      dup.items.length === 0
        ? emptyState("No duplicate conversations detected", "Each conversation ID appears in a single profile.", "check")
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
                  el("th", { text: "Conversation ID" }),
                  el("th", { text: "Profiles" }),
                  el("th", { cls: "is-num", text: "DB each" }),
                  el("th", { cls: "is-num", text: "Est. reclaimable" }),
                ),
              ),
              el(
                "tbody",
                undefined,
                ...dup.items.map((d) =>
                  el(
                    "tr",
                    undefined,
                    el("td", { cls: "mono is-primary", text: d.conversation_id }),
                    el("td", { text: d.profiles.map((pr) => ctx.mask(pr)).join(", ") }),
                    el("td", { cls: "is-num", text: fmtBytes(d.db_bytes_each) }),
                    el("td", { cls: "is-num", text: fmtBytes(d.reclaimable_bytes_est) }),
                  ),
                ),
              ),
            ),
          ),
    ),
  );

  // Crash logs
  const deadCrashes = rep.crash_logs.filter((c) => !c.pid_alive).map((c) => c.path);
  container.appendChild(
    card(
      {
        title: "Crash logs",
        subtitle: "Inactive crash logs can be quarantined with SHA-256 rollback receipts.",
        iconName: "trash",
        flush: rep.crash_logs.length > 0,
        actions:
          deadCrashes.length > 0
            ? [
                adminButton(isAdmin, `Quarantine ${deadCrashes.length} inactive`, {
                  cls: "btn btn-xs btn-danger",
                  onClick: () =>
                    openRemediationModal(ctx, {
                      kind: "quarantine_crash_log",
                      paths: deadCrashes,
                      title: "Quarantine inactive crash logs",
                      onDone: () => ctx.refreshView("antigravity"),
                    }),
                }),
              ]
            : undefined,
      },
      rep.crash_logs.length === 0
        ? emptyState("No crash logs found", undefined, "check")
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
                  el("th", { text: "File" }),
                  el("th", { text: "Profile" }),
                  el("th", { cls: "is-num", text: "Size" }),
                  el("th", { text: "PID" }),
                  el("th", { text: "Modified" }),
                  el("th", { text: "Action" }),
                ),
              ),
              el(
                "tbody",
                undefined,
                ...rep.crash_logs.map((c) =>
                  el(
                    "tr",
                    undefined,
                    el("td", { cls: "mono small", text: c.filename, title: maskPath(c.path, masked) }),
                    el("td", { text: ctx.mask(c.profile) }),
                    el("td", { cls: "is-num", text: fmtBytes(c.size_bytes) }),
                    el("td", undefined, pill(c.pid_hint ? `${c.pid_hint} ${c.pid_alive ? "alive" : "dead"}` : "None", c.pid_alive ? "warn" : "neutral", { small: true })),
                    el("td", { cls: "xsmall muted", text: fmtRelative(c.mtime_ms) }),
                    el(
                      "td",
                      undefined,
                      adminButton(isAdmin, "Quarantine", {
                        cls: "btn btn-xs",
                        disabled: c.pid_alive,
                        disabledReason: "Process is still running",
                        onClick: () =>
                          openRemediationModal(ctx, {
                            kind: "quarantine_crash_log",
                            paths: [c.path],
                            title: `Quarantine ${c.filename}`,
                            onDone: () => ctx.refreshView("antigravity"),
                          }),
                      }),
                    ),
                  ),
                ),
              ),
            ),
          ),
    ),
  );
}

function renderWorkspaceTab(container: HTMLElement, ctx: ViewContext): void {
  const isAdmin = ctx.isAdmin();
  const masked = ctx.state.prefs.privacyMask;
  const pathInput = el("input", {
    cls: "input mono grow",
    attrs: {
      type: "text",
      readonly: masked,
      placeholder: "Enter a workspace directory path inside allowed roots...",
      "aria-label": "Workspace directory path",
    },
    on: {
      input: (_ev, target) => {
        if (!masked) ctx.state.workspacePath = target.value;
      },
    },
  });
  pathInput.readOnly = masked;
  pathInput.value = masked
    ? ctx.state.workspacePath
      ? maskPath(ctx.state.workspacePath, true)
      : ""
    : ctx.state.workspacePath;

  const runAudit = async (): Promise<void> => {
    const p = (masked ? ctx.state.workspacePath : pathInput.value).trim();
    if (!p) {
      ctx.toast({ title: "Path required", message: "Enter a workspace directory to audit.", tone: "warn" });
      return;
    }
    try {
      ctx.state.workspaceAudit = await ctx.api.auditWorkspace(p);
      ctx.rerender();
    } catch (err) {
      ctx.toast({ title: "Workspace audit failed", message: ctx.mask(formatError(err)), tone: "crit" });
    }
  };

  container.appendChild(
    card(
      {
        title: "Workspace exclusion auditor",
        subtitle: "Bounded read-only walk checking ignore files, unignored build directories, and giant single-line files that trigger indexing loops.",
        iconName: "folder",
      },
      el(
        "div",
        { cls: "row" },
        pathInput,
        adminButton(isAdmin, "Audit workspace", {
          cls: "btn btn-primary",
          iconName: "search",
          onClick: () => void runAudit(),
        }),
      ),
      masked ? el("span", { cls: "field-hint", text: PRIVACY_EDIT_HINT }) : null,
    ),
  );

  const wa = ctx.state.workspaceAudit;
  if (!wa) return;

  const applyBtn = (label: string, target: ExclusionTarget): HTMLButtonElement =>
    adminButton(isAdmin, label, {
      cls: "btn btn-sm",
      onClick: () => openExclusionPreviewModal(ctx, wa.path, target, runAudit),
    });

  const vscodeText =
    typeof wa.recommended_vscode_settings === "string"
      ? wa.recommended_vscode_settings
      : fmtJson(wa.recommended_vscode_settings);

  container.appendChild(
    card(
      {
        title: `Audit result: ${maskPath(wa.path, masked)}`,
        subtitle: `Scanned ${fmtDateTime(wa.scanned_at_ms)} · ${wa.skipped_entries} skipped${wa.capped ? " · entry cap reached" : ""}`,
        actions: [
          pill(`Risk: ${wa.risk_level}`, toneForSeverity(wa.risk_level), { small: true }),
          pill(wa.has_vscode_watcher_exclude ? "Watcher exclude set" : "No watcher exclude", wa.has_vscode_watcher_exclude ? "good" : "warn", { small: true }),
        ],
      },
      el(
        "div",
        { cls: "chip-row" },
        ...wa.ignore_files.map((f) =>
          pill(`${f.name}: ${f.exists ? `${f.pattern_count} rules` : "missing"}`, f.exists ? "good" : "neutral", { small: true }),
        ),
      ),
      wa.missing_patterns.length > 0
        ? el(
            "div",
            { cls: "stack-xs" },
            el("div", { cls: "field-label", text: `Missing patterns (${wa.missing_patterns.length})` }),
            el("div", { cls: "chip-row" }, ...wa.missing_patterns.map((p) => pill(p, "warn", { small: true }))),
          )
        : notice("good", "All recommended ignore patterns are present"),
      el(
        "div",
        { cls: "grid-2" },
        el(
          "div",
          { cls: "stack-xs" },
          el("div", { cls: "field-label", text: `Unignored build directories (${wa.unignored_dirs.length})` }),
          wa.unignored_dirs.length === 0
            ? el("div", { cls: "small muted", text: "None found." })
            : el(
                "div",
                { cls: "stack-xs" },
                ...wa.unignored_dirs.map((d) =>
                  el("div", { cls: "kv-item" }, el("span", { cls: "mono small", text: d.rel_path }), el("span", { cls: "xsmall muted", text: `${d.kind} — ${d.reason}` })),
                ),
              ),
        ),
        el(
          "div",
          { cls: "stack-xs" },
          el("div", { cls: "field-label", text: `Giant single-line files (${wa.large_single_line_files.length})` }),
          wa.large_single_line_files.length === 0
            ? el("div", { cls: "small muted", text: "None found." })
            : el(
                "div",
                { cls: "stack-xs" },
                ...wa.large_single_line_files.map((f) =>
                  el(
                    "div",
                    { cls: "kv-item" },
                    el("span", { cls: "mono small", text: f.rel_path }),
                    el("span", { cls: "xsmall muted", text: `${fmtBytes(f.size_bytes)} · max line ${fmtBytes(f.max_line_bytes)} — ${f.reason}` }),
                  ),
                ),
              ),
        ),
      ),
      el(
        "div",
        { cls: "grid-2" },
        el(
          "div",
          { cls: "stack-xs" },
          el(
            "div",
            { cls: "row-between" },
            el("span", { cls: "field-label", text: "Recommended .antigravityignore" }),
            el("div", { cls: "row" }, applyBtn("Dry-run / Apply .antigravityignore", "antigravityignore"), applyBtn(".geminiignore", "geminiignore")),
          ),
          codeBlock(wa.recommended_ignore_text || "# No additions needed"),
        ),
        el(
          "div",
          { cls: "stack-xs" },
          el(
            "div",
            { cls: "row-between" },
            el("span", { cls: "field-label", text: "Recommended .vscode/settings.json" }),
            applyBtn("Dry-run / Apply VS Code", "vscode_settings"),
          ),
          codeBlock(vscodeText || "{}"),
        ),
      ),
    ),
  );
}

export function renderAntigravity(container: HTMLElement, ctx: ViewContext): void {
  const rep = ctx.state.antigravity;
  const isAdmin = ctx.isAdmin();
  const activeTab = ctx.state.agyTab;

  const triggerScan = async (deep: boolean): Promise<void> => {
    try {
      ctx.toast({ title: deep ? "Running deep size scan..." : "Running forensic scan...", tone: "info" });
      ctx.state.antigravity = await ctx.api.scanAntigravity(deep);
      ctx.toast({ title: "Scan complete", message: `Finished in ${ctx.state.antigravity.duration_ms} ms.`, tone: "good" });
      ctx.rerender();
    } catch (err) {
      ctx.toast({ title: "Scan failed", message: formatError(err), tone: "crit" });
    }
  };

  const tabs: ReadonlyArray<{ id: AgySubTab; label: string }> = [
    { id: "versions", label: "Versions & daemons" },
    { id: "logs", label: "Task logs & probe" },
    { id: "sqlite", label: "SQLite & WAL" },
    { id: "profiles", label: "Profiles & duplicates" },
    { id: "workspace", label: "Workspace audit" },
  ];

  container.appendChild(
    el(
      "div",
      { cls: "subnav" },
      el(
        "div",
        { cls: "subnav-tabs", attrs: { role: "tablist", "aria-label": "Antigravity sections" } },
        ...tabs.map((t) =>
          el("button", {
            cls: activeTab === t.id ? "subnav-tab is-active" : "subnav-tab",
            text: t.label,
            attrs: { type: "button", role: "tab", "aria-selected": String(activeTab === t.id) },
            on: {
              click: () => {
                ctx.state.agyTab = t.id;
                ctx.rerender();
              },
            },
          }),
        ),
      ),
      el(
        "div",
        { cls: "row-wrap" },
        rep
          ? el("span", { cls: "xsmall muted mono", text: `Scanned ${fmtRelative(rep.finished_at_ms)} (${rep.duration_ms} ms)` })
          : null,
        adminButton(isAdmin, "Run scan", {
          cls: "btn btn-sm btn-primary",
          iconName: "refresh",
          onClick: () => void triggerScan(false),
        }),
        adminButton(isAdmin, "Deep size scan", {
          cls: "btn btn-sm",
          onClick: () => void triggerScan(true),
        }),
      ),
    ),
  );

  if (activeTab === "workspace") {
    renderWorkspaceTab(container, ctx);
    return;
  }

  if (!rep) {
    container.appendChild(card({ title: "Antigravity forensics" }, loadingState("Loading forensic scan report...")));
    return;
  }

  if (activeTab === "versions") renderVersionsTab(container, ctx, rep, () => triggerScan(false));
  else if (activeTab === "logs") renderLogsTab(container, ctx, rep);
  else if (activeTab === "sqlite") renderSqliteTab(container, ctx, rep);
  else renderProfilesTab(container, ctx, rep);
}
