// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 6: Processes — instant search, category chips, orphans toggle,
// Flat / Grouped by app / Tree modes, multi-column sort, CSV export, drawer trigger.

import { clear, copyText, downloadText, el, toCsv } from "../dom.js";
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
  maskUser,
} from "../format.js";
import { icon } from "../icons.js";
import { toneLowerIsBetter } from "../polarity.js";
import type { ViewContext } from "../state.js";
import type { AppGroupSummary, ProcessItem, ProcessViewMode } from "../types.js";
import { card, emptyState, loadingState, pill, segmented, toggleSwitch } from "../ui.js";

const CATEGORIES: ReadonlyArray<readonly [string, string]> = [
  ["", "All"],
  ["antigravity", "Antigravity"],
  ["agent_mcp", "Agent & MCP"],
  ["vm_container", "VMs & Containers"],
  ["browser", "Browsers"],
  ["companion", "Companion"],
  ["build_index", "Build & Index"],
  ["system", "System"],
  ["other", "Other"],
];

const SORT_COLS: ReadonlyArray<{ key: string; label: string }> = [
  { key: "phys_written_bytes", label: "Phys writes" },
  { key: "write_bps", label: "Write/s" },
  { key: "logical_written_bytes", label: "Logical" },
  { key: "write_to_read_ratio", label: "W:R" },
  { key: "footprint_bytes", label: "Footprint" },
  { key: "rss_bytes", label: "RSS" },
  { key: "vsz_bytes", label: "VSZ" },
  { key: "leak_slope_mib_per_min", label: "Leak/m" },
  { key: "cpu_pct", label: "CPU" },
  { key: "open_fds", label: "FDs" },
  { key: "elapsed_sec", label: "Age" },
];

function metricOf(p: ProcessItem, key: string): number {
  const rec = p as unknown as Record<string, unknown>;
  const raw = rec[key];
  return typeof raw === "number" && Number.isFinite(raw) ? raw : -Infinity;
}

function filterAndSort(items: readonly ProcessItem[], ctx: ViewContext): ProcessItem[] {
  const f = ctx.state.processFilters;
  const q = f.q.trim().toLowerCase();
  const out = items.filter((p) => {
    if (f.category && p.category !== f.category) return false;
    if (f.orphansOnly && !p.is_orphan) return false;
    if (!q) return true;
    return (
      p.name.toLowerCase().includes(q) ||
      p.app_group.toLowerCase().includes(q) ||
      String(p.pid).includes(q) ||
      p.cmdline_redacted.toLowerCase().includes(q)
    );
  });
  out.sort((a, b) => {
    const da = metricOf(a, f.sort);
    const db = metricOf(b, f.sort);
    if (da === db) return a.pid - b.pid;
    return f.order === "asc" ? da - db : db - da;
  });
  return out;
}

function buildProcessRow(ctx: ViewContext, p: ProcessItem, depth = 0): HTMLElement {
  const masked = ctx.state.prefs.privacyMask;
  const nameCell = el(
    "td",
    { cls: "is-primary" },
    el(
      "div",
      { cls: "tree-indent", styles: depth > 0 ? { "padding-left": `${Math.min(depth, 8) * 16}px` } : undefined },
      depth > 0 ? el("span", { cls: "tree-guide", text: "└─" }) : null,
      el("span", { text: p.name }),
      p.is_orphan ? pill("Orphan", "warn", { small: true }) : null,
      p.is_stale_binary ? pill("Stale", "warn", { small: true }) : null,
      p.is_indexing_suspect ? pill("Loop", "crit", { small: true }) : null,
      p.is_protected ? pill("Locked", "neutral", { small: true, title: p.protected_reason ?? "Protected" }) : null,
    ),
    el("div", {
      cls: "xsmall muted mono",
      styles: depth > 0 ? { "padding-left": `${Math.min(depth, 8) * 16 + 18}px` } : undefined,
      text: `PID ${p.pid} · ${maskUser(p.user, masked)} · ${categoryLabel(p.category)}`,
    }),
  );

  return el(
    "tr",
    { cls: "is-clickable", on: { click: () => ctx.openProcess(p.pid) } },
    nameCell,
    el("td", { cls: "is-num", text: p.io_available ? fmtBytes(p.phys_written_bytes) : "—" }),
    el("td", {
      cls: "is-num",
      text: p.io_available ? fmtBps(p.write_bps) : "—",
    }),
    el("td", { cls: "is-num", text: p.io_available ? fmtBytes(p.logical_written_bytes) : "—" }),
    el("td", { cls: "is-num", text: fmtRatio(p.write_to_read_ratio) }),
    el("td", { cls: "is-num", text: fmtBytes(p.footprint_bytes) }),
    el("td", { cls: "is-num muted", text: fmtBytes(p.rss_bytes) }),
    el("td", { cls: "is-num muted", text: fmtBytes(p.vsz_bytes) }),
    el("td", {
      cls: "is-num",
      text: fmtSigned(p.leak_slope_mib_per_min, 1, ""),
    }),
    el(
      "td",
      { cls: "is-num" },
      p.cpu_pct >= 75
        ? pill(fmtPct(p.cpu_pct, 0), toneLowerIsBetter(p.cpu_pct, 75, 90), { small: true })
        : fmtPct(p.cpu_pct, 1),
    ),
    el("td", { cls: "is-num", text: fmtNum(p.open_fds) }),
    el("td", { cls: "is-num", text: fmtDurationSec(p.elapsed_sec) }),
  );
}

function buildTreeOrder(items: readonly ProcessItem[]): Array<{ proc: ProcessItem; depth: number }> {
  const byPid = new Map<number, ProcessItem>();
  const children = new Map<number, ProcessItem[]>();
  for (const p of items) byPid.set(p.pid, p);
  const roots: ProcessItem[] = [];
  for (const p of items) {
    if (p.ppid !== p.pid && byPid.has(p.ppid)) {
      const list = children.get(p.ppid) ?? [];
      list.push(p);
      children.set(p.ppid, list);
    } else {
      roots.push(p);
    }
  }
  const out: Array<{ proc: ProcessItem; depth: number }> = [];
  const visited = new Set<number>();
  const walk = (node: ProcessItem, depth: number): void => {
    if (visited.has(node.pid)) return;
    visited.add(node.pid);
    out.push({ proc: node, depth });
    const kids = children.get(node.pid);
    if (kids) {
      for (const kid of kids) walk(kid, depth + 1);
    }
  };
  for (const r of roots) walk(r, 0);
  for (const p of items) {
    if (!visited.has(p.pid)) walk(p, 0);
  }
  return out;
}

function aggregateGroups(items: readonly ProcessItem[]): AppGroupSummary[] {
  const map = new Map<string, AppGroupSummary>();
  for (const p of items) {
    const key = p.app_group || p.name;
    const cur = map.get(key) ?? {
      app_group: key,
      category: p.category,
      proc_count: 0,
      cpu_pct: 0,
      footprint_bytes: 0,
      phys_written_bytes: 0,
      logical_written_bytes: 0,
      write_bps: 0,
    };
    cur.proc_count += 1;
    cur.cpu_pct += p.cpu_pct;
    cur.footprint_bytes += p.footprint_bytes;
    cur.phys_written_bytes += p.phys_written_bytes;
    cur.logical_written_bytes += p.logical_written_bytes;
    cur.write_bps += p.write_bps;
    map.set(key, cur);
  }
  return Array.from(map.values()).sort((a, b) => b.phys_written_bytes - a.phys_written_bytes);
}

const GROUP_SORT_COLS: ReadonlyArray<{ key: string; label: string }> = [
  { key: "proc_count", label: "Procs" },
  { key: "phys_written_bytes", label: "Phys writes" },
  { key: "write_bps", label: "Write/s" },
  { key: "logical_written_bytes", label: "Logical" },
  { key: "footprint_bytes", label: "Footprint" },
  { key: "cpu_pct", label: "CPU" },
];

function groupMetricOf(g: AppGroupSummary, key: string): number {
  const rec = g as unknown as Record<string, unknown>;
  const raw = rec[key];
  return typeof raw === "number" && Number.isFinite(raw) ? raw : g.phys_written_bytes;
}

function sortGroups(groups: readonly AppGroupSummary[], sortKey: string, order: "asc" | "desc"): AppGroupSummary[] {
  return [...groups].sort((a, b) => {
    const da = groupMetricOf(a, sortKey);
    const db = groupMetricOf(b, sortKey);
    if (da === db) return a.app_group.localeCompare(b.app_group);
    return order === "asc" ? da - db : db - da;
  });
}

function buildCsv(items: readonly ProcessItem[], masked: boolean): string {
  const headers = [
    "pid",
    "ppid",
    "name",
    "app_group",
    "category",
    "user",
    "cpu_pct",
    "footprint_bytes",
    "rss_bytes",
    "vsz_bytes",
    "phys_written_bytes",
    "logical_written_bytes",
    "write_bps",
    "open_fds",
    "elapsed_sec",
    "is_orphan",
    "is_protected",
    "exe_path",
  ];
  return toCsv(
    headers,
    items.map((p) => [
      p.pid,
      p.ppid,
      p.name,
      p.app_group,
      p.category,
      maskUser(p.user, masked),
      p.cpu_pct,
      p.footprint_bytes,
      p.rss_bytes,
      p.vsz_bytes,
      p.phys_written_bytes,
      p.logical_written_bytes,
      p.write_bps,
      p.open_fds ?? "",
      p.elapsed_sec,
      p.is_orphan,
      p.is_protected,
      maskPath(p.exe_path, masked),
    ]),
  );
}

export function renderProcesses(container: HTMLElement, ctx: ViewContext): void {
  const resp = ctx.state.processes;
  const f = ctx.state.processFilters;
  const masked = ctx.state.prefs.privacyMask;

  const tableSlot = el("div");
  const countLabel = el("span", { cls: "xsmall muted mono" });

  const renderTable = (): void => {
    clear(tableSlot);
    if (!resp) {
      tableSlot.appendChild(loadingState("Loading process table..."));
      return;
    }
    const items = filterAndSort(resp.processes, ctx);
    countLabel.textContent = `Showing ${items.length} of ${resp.total_processes} processes`;

    if (items.length === 0) {
      tableSlot.appendChild(emptyState("No matching processes", "Adjust your search or category filter.", "search"));
      return;
    }

    if (f.viewMode === "grouped") {
      const rawGroups =
        !f.q && !f.category && !f.orphansOnly && resp.groups.length > 0
          ? resp.groups
          : aggregateGroups(items);
      const groups = sortGroups(rawGroups, f.sort, f.order);
      const tbody = el("tbody");
      for (const g of groups) {
        const expanded = f.expandedGroups.has(g.app_group);
        tbody.appendChild(
          el(
            "tr",
            {
              cls: "is-clickable",
              on: {
                click: () => {
                  if (expanded) f.expandedGroups.delete(g.app_group);
                  else f.expandedGroups.add(g.app_group);
                  renderTable();
                },
              },
            },
            el(
              "td",
              { cls: "is-primary" },
              el(
                "span",
                { cls: "row", styles: { gap: "6px" } },
                icon(expanded ? "chevronDown" : "chevronRight", "icon-sm muted"),
                g.app_group,
                pill(categoryLabel(g.category), g.category === "antigravity" ? "info" : "neutral", { small: true }),
              ),
            ),
            el("td", { cls: "is-num", text: fmtNum(g.proc_count) }),
            el("td", { cls: "is-num", text: fmtBytes(g.phys_written_bytes) }),
            el("td", { cls: "is-num", text: fmtBps(g.write_bps) }),
            el("td", { cls: "is-num", text: fmtBytes(g.logical_written_bytes) }),
            el("td", { cls: "is-num", text: fmtBytes(g.footprint_bytes) }),
            el("td", { cls: "is-num", text: fmtPct(g.cpu_pct, 1) }),
          ),
        );
        if (expanded) {
          const members = items.filter((p) => (p.app_group || p.name) === g.app_group);
          for (const m of members) {
            tbody.appendChild(
              el(
                "tr",
                { cls: "is-clickable", on: { click: () => ctx.openProcess(m.pid) } },
                el(
                  "td",
                  { styles: { "padding-left": "32px" } },
                  el("span", { cls: "mono small", text: `${m.name} (${m.pid})` }),
                ),
                el("td", { cls: "is-num muted", text: "1" }),
                el("td", { cls: "is-num", text: fmtBytes(m.phys_written_bytes) }),
                el("td", { cls: "is-num", text: fmtBps(m.write_bps) }),
                el("td", { cls: "is-num", text: fmtBytes(m.logical_written_bytes) }),
                el("td", { cls: "is-num", text: fmtBytes(m.footprint_bytes) }),
                el("td", { cls: "is-num", text: fmtPct(m.cpu_pct, 1) }),
              ),
            );
          }
        }
      }
      tableSlot.appendChild(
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
                el("th", { text: "Application group" }),
                ...GROUP_SORT_COLS.map((col) =>
                  el("th", {
                    cls: `is-num is-sortable${f.sort === col.key ? " is-sorted" : ""}`,
                    text: f.sort === col.key ? `${col.label} ${f.order === "asc" ? "↑" : "↓"}` : col.label,
                    on: {
                      click: () => {
                        if (f.sort === col.key) f.order = f.order === "asc" ? "desc" : "asc";
                        else {
                          f.sort = col.key;
                          f.order = "desc";
                        }
                        renderTable();
                      },
                    },
                  }),
                ),
              ),
            ),
            tbody,
          ),
        ),
      );
      return;
    }

    const bodyRows =
      f.viewMode === "tree"
        ? buildTreeOrder(items).map(({ proc, depth }) => buildProcessRow(ctx, proc, depth))
        : items.map((p) => buildProcessRow(ctx, p, 0));

    tableSlot.appendChild(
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
              el("th", { text: "Process" }),
              ...SORT_COLS.map((col) =>
                el("th", {
                  cls: `is-num is-sortable${f.sort === col.key ? " is-sorted" : ""}`,
                  text: f.sort === col.key ? `${col.label} ${f.order === "asc" ? "↑" : "↓"}` : col.label,
                  on: {
                    click: () => {
                      if (f.sort === col.key) f.order = f.order === "asc" ? "desc" : "asc";
                      else {
                        f.sort = col.key;
                        f.order = "desc";
                      }
                      void ctx.refreshView("processes");
                      renderTable();
                    },
                  },
                }),
              ),
            ),
          ),
          el("tbody", undefined, ...bodyRows),
        ),
      ),
    );
  };

  const searchInput = el("input", {
    cls: "input input-sm grow",
    id: "agy-proc-search",
    attrs: {
      type: "search",
      placeholder: "Filter by name, app group, PID, or command (press /)...",
      "aria-label": "Filter processes",
    },
    on: {
      input: (_ev, target) => {
        f.q = target.value;
        renderTable();
      },
      keydown: (ev) => {
        if (ev.key === "Enter") void ctx.refreshView("processes");
      },
    },
  });
  searchInput.value = f.q;

  const catChips = el(
    "div",
    { cls: "chip-row" },
    ...CATEGORIES.map(([id, label]) =>
      el("button", {
        cls: f.category === id ? "chip is-active" : "chip",
        text: label,
        attrs: { type: "button" },
        on: {
          click: () => {
            f.category = id;
            void ctx.refreshView("processes");
            ctx.rerender();
          },
        },
      }),
    ),
  );

  const modeSeg = segmented<ProcessViewMode>(
    [
      { id: "flat", label: "Flat" },
      { id: "grouped", label: "Grouped by app" },
      { id: "tree", label: "Tree" },
    ],
    f.viewMode,
    (next) => {
      f.viewMode = next;
      ctx.rerender();
    },
    { ariaLabel: "Process view mode" },
  );

  const exportCsvBtn = el(
    "button",
    {
      cls: "btn btn-sm",
      attrs: { type: "button", disabled: !resp },
      on: {
        click: () => {
          if (!resp) return;
          const csv = buildCsv(filterAndSort(resp.processes, ctx), masked);
          downloadText("agy-guard-processes.csv", csv, "text/csv; charset=utf-8");
          ctx.toast({ title: "Downloaded processes CSV", tone: "info" });
        },
      },
    },
    icon("download", "icon-sm"),
    "CSV",
  );

  const copyCsvBtn = el(
    "button",
    {
      cls: "btn btn-sm",
      attrs: { type: "button", disabled: !resp },
      on: {
        click: async () => {
          if (!resp) return;
          const ok = await copyText(buildCsv(filterAndSort(resp.processes, ctx), masked));
          ctx.toast({ title: ok ? "Copied CSV to clipboard" : "Clipboard unavailable", tone: ok ? "info" : "warn" });
        },
      },
    },
    icon("copy", "icon-sm"),
    "Copy CSV",
  );

  container.appendChild(
    card(
      {
        title: "Process explorer",
        subtitle: "Click any process to open the inspector drawer with lineage, history, and safety-guarded controls.",
        iconName: "processes",
        actions: [countLabel, modeSeg, copyCsvBtn, exportCsvBtn],
      },
      el(
        "div",
        { cls: "row-wrap" },
        searchInput,
        toggleSwitch(f.orphansOnly, "Orphans only", (next) => {
          f.orphansOnly = next;
          void ctx.refreshView("processes");
          renderTable();
        }),
      ),
      catChips,
      tableSlot,
    ),
  );

  renderTable();
}
