// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 9: Storage & Settings — 4-tier persistence diagram, SQLite PRAGMAs,
// self-write budget & benchmark, runtime settings, UI prefs, and session card.

import { getChartPalette, mountBarChart } from "../charts.js";
import { el } from "../dom.js";
import { PRIVACY_EDIT_HINT, editionLabel, fmtBytes, fmtDateTime, fmtNum, fmtPct, fmtRatio, maskOrigin, maskPath } from "../format.js";
import { icon } from "../icons.js";
import { toneLowerIsBetter } from "../polarity.js";
import { playAlertChime, requestNotificationPermission } from "../prefs.js";
import type { ViewContext } from "../state.js";
import type { Density, StorageAction, StorageBenchmarkDetail, ThemeChoice } from "../types.js";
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
  segmented,
  toggleSwitch,
} from "../ui.js";

function splitLines(raw: string): string[] {
  return raw
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function isBenchmarkDetail(raw: unknown): raw is StorageBenchmarkDetail {
  return Boolean(raw && typeof raw === "object" && Array.isArray((raw as StorageBenchmarkDetail).modes));
}

function fmtPragmaEnum(raw: number | string, names: Readonly<Record<string, string>>): string {
  const s = String(raw).trim();
  const mapped = names[s];
  return mapped ? `${s} (${mapped})` : s.toUpperCase();
}

function fmtPageSizePragma(raw: number | string): string {
  const n = Number(raw);
  if (Number.isFinite(n) && n > 0) return `${fmtNum(n)} B (${fmtBytes(n, 0)})`;
  return String(raw);
}

function fmtCheckpointPragma(raw: number | string, pageSizeRaw: number | string): string {
  const pages = Number(raw);
  const pageSize = Number(pageSizeRaw);
  if (!Number.isFinite(pages) || pages < 0) return String(raw);
  if (Number.isFinite(pageSize) && pageSize > 0) {
    return `${fmtNum(pages)} pages (${fmtBytes(pages * pageSize, 0)})`;
  }
  return `${fmtNum(pages)} pages`;
}

function fmtJournalLimitPragma(raw: number | string): string {
  const n = Number(raw);
  if (!Number.isFinite(n)) return String(raw);
  if (n < 0) return `${n} (unlimited)`;
  if (n === 0) return "0 (truncate)";
  return `${fmtNum(n)} B (${fmtBytes(n, 0)})`;
}

export function renderStorage(container: HTMLElement, ctx: ViewContext): void {
  const st = ctx.state.storage;
  const settings = ctx.state.settings;
  const isAdmin = ctx.isAdmin();
  const masked = ctx.state.prefs.privacyMask;
  const pal = getChartPalette();

  const runAction = async (action: StorageAction, label: string): Promise<void> => {
    try {
      const res = await ctx.api.storageAction(action);
      ctx.state.lastStorageMsg = res.message;
      if (action === "benchmark" && isBenchmarkDetail(res.detail)) {
        ctx.state.lastBenchmark = res.detail;
      }
      ctx.toast({ title: label, message: ctx.mask(res.message), tone: res.ok ? "good" : "warn" });
      await ctx.refreshView("storage");
    } catch (err) {
      ctx.toast({ title: `${label} failed`, message: formatError(err), tone: "crit" });
    }
  };

  if (!st) {
    container.appendChild(card({ title: "Storage engine" }, loadingState("Loading persistence stats...")));
  } else {
    const t = st.tiers;
    // 1. 4-tier persistence diagram
    container.appendChild(
      card(
        {
          title: "Four-tier persistence architecture",
          subtitle: "Live 1–2s samples stay strictly in RAM (zero SSD writes). Rollups flush in coalesced 4 KiB STRICT transactions.",
          iconName: "layers",
          actions: [
            pill(st.memory_only ? "Memory-only" : "SQLite WAL", st.memory_only ? "info" : "good", { small: true }),
            pill(`SQLite ${st.sqlite_version}`, "neutral", { small: true }),
          ],
        },
        el(
          "div",
          { cls: "tier-diagram" },
          el("div", { cls: "tier-node" }, el("span", { cls: "tier-tag", text: "Tier 0 · RAM" }), el("span", { cls: "tier-name", text: "Live ring buffer" }), el("span", { cls: "tier-num", text: `${fmtNum(t.ring_len)} / ${fmtNum(t.ring_capacity)}` }), el("span", { cls: "xsmall muted", text: "0 SSD writes" })),
          el("div", { cls: "tier-node" }, el("span", { cls: "tier-tag", text: "Tier 1 · 1m" }), el("span", { cls: "tier-name", text: "Minute rollups" }), el("span", { cls: "tier-num", text: fmtNum(t.rollups_1m_count) }), el("span", { cls: "xsmall muted", text: `${t.pending_1m} pending in RAM` })),
          el("div", { cls: "tier-node" }, el("span", { cls: "tier-tag", text: "Tier 2 · 1h" }), el("span", { cls: "tier-name", text: "Hourly rollups" }), el("span", { cls: "tier-num", text: fmtNum(t.rollups_1h_count) }), el("span", { cls: "xsmall muted", text: settings ? `${fmtNum(settings.retention_1h_days)}-day retention` : "Retention from settings" })),
          el("div", { cls: "tier-node" }, el("span", { cls: "tier-tag", text: "Tier 3 · 1d" }), el("span", { cls: "tier-name", text: "Daily rollups" }), el("span", { cls: "tier-num", text: fmtNum(t.rollups_1d_count) }), el("span", { cls: "xsmall muted", text: settings ? `${fmtNum(settings.retention_1d_days)}-day retention` : "Retention from settings" })),
        ),
        kvGrid(
          [
            { key: "SMART snapshots", val: fmtNum(t.smart_snapshots_count), mono: true },
            { key: "Daily writers", val: fmtNum(t.process_writes_daily_count), mono: true },
            { key: "Alerts", val: fmtNum(t.alerts_count), mono: true },
            { key: "Policies", val: fmtNum(t.policies_count), mono: true },
            { key: "Quarantine items", val: fmtNum(t.quarantine_count), mono: true },
            { key: "Audit entries", val: fmtNum(t.audit_count), mono: true },
            { key: "Scan runs", val: fmtNum(t.scan_runs_count), mono: true },
            { key: "Last flush", val: fmtDateTime(st.last_flush_ms), mono: true },
          ],
          "kv-grid-4",
        ),
      ),
    );

    // 2. SQLite PRAGMAs & Self-Write Budget
    const sb = st.self_budget;
    const bTone = sb.memory_only ? "info" : sb.throttled ? "crit" : toneLowerIsBetter(sb.used_pct, 70, 95);
    container.appendChild(
      el(
        "div",
        { cls: "grid-2" },
        card(
          {
            title: "SQLite PRAGMAs & file sizes",
            subtitle: `${maskPath(st.db_path, masked)} · schema v${st.schema_version}`,
            iconName: "database",
          },
          kvGrid([
            { key: "page_size", val: fmtPageSizePragma(st.pragmas.page_size), mono: true },
            { key: "journal_mode", val: String(st.pragmas.journal_mode).toUpperCase(), mono: true },
            { key: "synchronous", val: fmtPragmaEnum(st.pragmas.synchronous, { "0": "OFF", "1": "NORMAL", "2": "FULL", "3": "EXTRA" }), mono: true },
            { key: "temp_store", val: fmtPragmaEnum(st.pragmas.temp_store, { "0": "DEFAULT", "1": "FILE", "2": "MEMORY" }), mono: true },
            { key: "wal_autocheckpoint", val: fmtCheckpointPragma(st.pragmas.wal_autocheckpoint, st.pragmas.page_size), mono: true },
            { key: "journal_size_limit", val: fmtJournalLimitPragma(st.pragmas.journal_size_limit), mono: true },
            { key: "auto_vacuum", val: fmtPragmaEnum(st.pragmas.auto_vacuum, { "0": "NONE", "1": "FULL", "2": "INCREMENTAL" }), mono: true },
            { key: "DB / WAL", val: `${fmtBytes(st.sizes.db_bytes)} / ${fmtBytes(st.sizes.wal_bytes)}`, mono: true },
            { key: "SHM / Freelist", val: `${fmtBytes(st.sizes.shm_bytes)} / ${fmtBytes(st.sizes.freelist_bytes)}`, mono: true },
          ]),
        ),
        card(
          {
            title: "Self-write budget & maintenance",
            subtitle: "Coalesced writes throttle automatically if the daily cap is reached.",
            iconName: "shield",
            actions: [pill(sb.throttled ? "Throttled" : sb.memory_only ? "Memory-only" : "Within budget", bTone, { small: true })],
          },
          el(
            "div",
            { cls: "row-between small mono" },
            el("span", { text: `${fmtBytes(sb.physical_bytes_today)} / ${fmtBytes(sb.budget_bytes)}` }),
            el("span", { text: fmtPct(sb.used_pct) }),
          ),
          meter(sb.used_pct, bTone, { size: "lg", markers: [{ at: 70, label: "70%" }, { at: 95, crit: true, label: "95%" }] }),
          el(
            "div",
            { cls: "row-wrap" },
            adminButton(isAdmin, "Flush now", { cls: "btn btn-sm", onClick: () => void runAction("flush", "Flush complete") }),
            adminButton(isAdmin, "Compact", { cls: "btn btn-sm", onClick: () => void runAction("compact", "Compaction complete") }),
            adminButton(isAdmin, "Integrity check", { cls: "btn btn-sm", onClick: () => void runAction("integrity_check", "Integrity check") }),
            adminButton(isAdmin, "Run write-amp benchmark", { cls: "btn btn-sm btn-primary", iconName: "activity", onClick: () => void runAction("benchmark", "Benchmark complete") }),
          ),
          ctx.state.lastStorageMsg ? notice("info", "Last maintenance result", ctx.mask(ctx.state.lastStorageMsg)) : null,
        ),
      ),
    );
  }

  // 3. Write-Amplification Benchmark Chart
  const bench = ctx.state.lastBenchmark ?? st?.last_benchmark ?? null;
  const benchBox = el("div", { cls: "chart-box" });
  container.appendChild(
    card(
      {
        title: "Write-amplification benchmark",
        subtitle: bench
          ? `Measured in an isolated temp directory (${bench.sample_count} samples, batch ${bench.flush_batch_size}) and cleaned up immediately.`
          : "Compares naive JSON rewrites, 32 KiB full-sync SQLite, and coalesced 4 KiB STRICT SQLite in a temporary directory.",
        iconName: "activity",
      },
      bench
        ? el(
            "div",
            { cls: "stack-sm" },
            benchBox,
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
                    el("th", { text: "Mode" }),
                    el("th", { cls: "is-num", text: "Page" }),
                    el("th", { cls: "is-num", text: "Txns" }),
                    el("th", { cls: "is-num", text: "Bytes written" }),
                    el("th", { cls: "is-num", text: "Per sample" }),
                    el("th", { cls: "is-num", text: "Peak WAL" }),
                    el("th", { cls: "is-num", text: "Elapsed" }),
                    el("th", { cls: "is-num", text: "vs. coalesced" }),
                  ),
                ),
                el(
                  "tbody",
                  undefined,
                  ...bench.modes.map((m) =>
                    el(
                      "tr",
                      undefined,
                      el("td", { cls: "is-primary", text: m.label || m.mode }),
                      el("td", { cls: "is-num", text: m.page_size ? fmtBytes(m.page_size, 0) : "—" }),
                      el("td", { cls: "is-num", text: fmtNum(m.transactions) }),
                      el("td", { cls: "is-num", text: fmtBytes(m.bytes_written_est) }),
                      el("td", { cls: "is-num", text: fmtBytes(m.bytes_per_sample) }),
                      el("td", { cls: "is-num", text: fmtBytes(m.wal_peak_bytes) }),
                      el("td", { cls: "is-num", text: `${m.elapsed_ms.toFixed(1)} ms` }),
                      el("td", { cls: "is-num" }, pill(fmtRatio(m.amp_vs_coalesced), m.amp_vs_coalesced <= 1.05 ? "good" : m.amp_vs_coalesced >= 10 ? "crit" : "warn", { small: true })),
                    ),
                  ),
                ),
              ),
            ),
          )
        : emptyState("No benchmark run yet", "Click Run write-amp benchmark above to measure real temp-directory I/O.", "activity"),
    ),
  );

  if (bench) {
    ctx.registerCleanup(
      mountBarChart(benchBox, {
        items: bench.modes.map((m) => ({
          label: m.label || m.mode,
          amount: m.bytes_written_est,
          color: m.mode.includes("coalesced") ? pal.good : m.mode.includes("json") ? pal.crit : pal.warn,
          note: `${fmtRatio(m.amp_vs_coalesced)} vs. coalesced`,
        })),
        primaryLabel: "Bytes written",
        formatY: (v) => fmtBytes(v, 1),
        showValues: true,
        ariaLabel: "Storage write-amplification benchmark comparison",
      }),
    );
  }

  // 4. Runtime Settings Form
  if (settings) {
    const mkNum = (label: string, val: number, min: number, hint?: string, max?: number) => {
      const inp = el("input", { cls: "input mono", attrs: { type: "number", min, max, disabled: !isAdmin, "aria-label": label } });
      inp.value = String(val);
      return {
        inp,
        wrap: el("div", { cls: "field" }, el("label", { cls: "field-label", text: label }), inp, hint ? el("span", { cls: "field-hint", text: hint }) : null),
      };
    };
    const mkArea = (label: string, vals: string[], hint: string, isPath = false) => {
      const locked = isPath && masked;
      const area = el("textarea", {
        cls: "textarea",
        attrs: { rows: String(3), disabled: !isAdmin, readonly: locked, "aria-label": label },
      });
      area.readOnly = locked;
      area.value = (locked ? vals.map((p) => maskPath(p, true)) : vals).join("\n");
      return {
        area,
        wrap: el(
          "div",
          { cls: "field" },
          el("label", { cls: "field-label", text: label }),
          area,
          el("span", { cls: "field-hint", text: locked ? PRIVACY_EDIT_HINT : hint }),
        ),
      };
    };

    const realQuota = settings.quota_cache_path;
    const realGemini = [...settings.gemini_roots];
    const realWorkspace = [...settings.workspace_roots];

    const fTbw = mkNum("Rated TBW (nominal)", settings.rated_tbw, 10, "Reference only, not vendor spec");
    const fSample = mkNum("Sample interval (sec)", settings.sample_interval_sec, 1, "1 to 60 seconds", 60);
    const fFlush = mkNum("Flush interval (sec)", settings.flush_interval_sec, 10, "10 to 86,400 seconds", 86400);
    const fBudget = mkNum("Daily write budget (bytes)", settings.daily_write_budget_bytes, 65536, `Currently ${fmtBytes(settings.daily_write_budget_bytes)}`);
    const fRet1m = mkNum("1m retention (days)", settings.retention_1m_days, 1);
    const fRet1h = mkNum("1h retention (days)", settings.retention_1h_days, 1);
    const fRet1d = mkNum("1d retention (days)", settings.retention_1d_days, 1);
    const fQuota = el("input", {
      cls: "input mono",
      attrs: {
        type: "text",
        disabled: !isAdmin,
        readonly: masked,
        placeholder: "Optional path to local quota cache JSON",
        "aria-label": "Quota cache path",
      },
    });
    fQuota.readOnly = masked;
    fQuota.value = masked ? (realQuota ? maskPath(realQuota, true) : "") : (realQuota ?? "");

    const fGemini = mkArea("Gemini roots", realGemini, "One path per line", true);
    const fWorkspace = mkArea("Workspace roots", realWorkspace, "One path per line (confines workspace auditor)", true);
    const fProtected = mkArea("Extra protected process names", settings.protected_names, "One name per line or comma-separated");

    const form = el(
      "form",
      {
        cls: "stack",
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (!isAdmin) return;
            try {
              const res = await ctx.api.updateSettings({
                rated_tbw: Number(fTbw.inp.value),
                sample_interval_sec: Number(fSample.inp.value),
                flush_interval_sec: Number(fFlush.inp.value),
                daily_write_budget_bytes: Number(fBudget.inp.value),
                retention_1m_days: Number(fRet1m.inp.value),
                retention_1h_days: Number(fRet1h.inp.value),
                retention_1d_days: Number(fRet1d.inp.value),
                quota_cache_path: masked ? realQuota : (fQuota.value.trim() || null),
                gemini_roots: masked ? realGemini : splitLines(fGemini.area.value),
                workspace_roots: masked ? realWorkspace : splitLines(fWorkspace.area.value),
                protected_names: splitLines(fProtected.area.value),
              });
              ctx.state.settings = res.settings;
              ctx.toast({ title: "Settings saved", tone: "good" });
              ctx.rerender();
            } catch (err) {
              ctx.toast({ title: "Could not save settings", message: formatError(err), tone: "crit" });
            }
          },
        },
      },
      el("div", { cls: "grid-4" }, fTbw.wrap, fSample.wrap, fFlush.wrap, fBudget.wrap),
      el(
        "div",
        { cls: "grid-4" },
        fRet1m.wrap,
        fRet1h.wrap,
        fRet1d.wrap,
        el(
          "div",
          { cls: "field" },
          el("label", { cls: "field-label", text: "Quota cache path" }),
          fQuota,
          masked ? el("span", { cls: "field-hint", text: PRIVACY_EDIT_HINT }) : null,
        ),
      ),
      el("div", { cls: "grid-3" }, fGemini.wrap, fWorkspace.wrap, fProtected.wrap),
      el(
        "div",
        { cls: "row-between" },
        el("span", { cls: "xsmall muted", text: settings.quarantine_dir ? `Quarantine dir: ${maskPath(settings.quarantine_dir, masked)}` : "" }),
        adminButton(isAdmin, "Save settings", { cls: "btn btn-sm btn-primary", type: "submit" }),
      ),
    );

    container.appendChild(
      card(
        {
          title: "Runtime settings",
          subtitle: "Persisted diff-only on the server. Never stores authentication tokens.",
          iconName: "sliders",
        },
        form,
      ),
    );
  }

  // 5. UI Preferences & Security / Session
  const prefs = ctx.state.prefs;
  const auth = ctx.state.auth;
  const origin = typeof window !== "undefined" && window.location?.origin ? window.location.origin : "http://127.0.0.1:8765";

  container.appendChild(
    el(
      "div",
      { cls: "grid-2" },
      card(
        {
          title: "Interface preferences",
          subtitle: "Saved locally in browser storage (non-sensitive UI options only).",
          iconName: "sun",
        },
        el(
          "div",
          { cls: "row-between" },
          el("span", { cls: "small", text: "Theme" }),
          segmented<ThemeChoice>(
            [
              { id: "obsidian", label: "Obsidian" },
              { id: "alabaster", label: "Alabaster" },
              { id: "contrast", label: "Contrast" },
              { id: "system", label: "System" },
            ],
            prefs.theme,
            (theme) => ctx.updatePrefs({ theme }),
            { ariaLabel: "Color theme" },
          ),
        ),
        el(
          "div",
          { cls: "row-between" },
          el("span", { cls: "small", text: "Density" }),
          segmented<Density>(
            [
              { id: "comfortable", label: "Comfortable" },
              { id: "compact", label: "Compact" },
            ],
            prefs.density,
            (density) => ctx.updatePrefs({ density }),
            { ariaLabel: "Layout density" },
          ),
        ),
        toggleSwitch(prefs.privacyMask, "Privacy mask (hide host, user, serial, and home paths)", (privacyMask) =>
          ctx.updatePrefs({ privacyMask }),
        ),
        toggleSwitch(prefs.notifications, "Desktop notifications for new alerts", async (next) => {
          if (next) {
            const granted = await requestNotificationPermission();
            if (!granted) {
              ctx.toast({ title: "Notifications blocked", message: "Allow notifications in your browser settings first.", tone: "warn" });
              ctx.updatePrefs({ notifications: false });
              return;
            }
          }
          ctx.updatePrefs({ notifications: next });
        }),
        el(
          "div",
          { cls: "row-between" },
          toggleSwitch(prefs.alertChime, "Subtle Web Audio alert chime", (alertChime) => ctx.updatePrefs({ alertChime })),
          el(
            "button",
            {
              cls: "btn btn-xs",
              attrs: { type: "button" },
              on: { click: () => playAlertChime(false) },
            },
            icon("volume", "icon-sm"),
            "Test chime",
          ),
        ),
      ),
      // TODO(security): multi-user OIDC/OAuth 2.0 and MFA are planned for shared remote deployments.
      card(
        {
          title: "Security & session",
          subtitle: "Session cookie is HttpOnly and SameSite=Strict with per-session CSRF protection.",
          iconName: "lock",
          actions: [
            el(
              "button",
              { cls: "btn btn-sm btn-danger", attrs: { type: "button" }, on: { click: () => void ctx.signOut() } },
              icon("logout", "icon-sm"),
              "Sign out",
            ),
          ],
        },
        kvGrid([
          { key: "Edition", val: editionLabel(ctx.getEdition()) },
          { key: "Role", val: auth?.role ?? "—", tone: auth?.role === "admin" ? "good" : "info" },
          { key: "Auth mode", val: auth?.auth_mode ?? "—" },
          { key: "Session expires", val: fmtDateTime(auth?.expires_at_ms), mono: true },
          { key: "Transport", val: auth?.tls_enabled ? "HTTPS (TLS)" : "Loopback HTTP", tone: auth?.tls_enabled ? "good" : "info" },
          { key: "CSP & CSRF", val: "Strict self · X-CSRF-Token", tone: "good" },
        ]),
        el("div", { cls: "field-label", text: "OpenMetrics / Prometheus endpoint" }),
        codeBlock(`curl -sS -H "Authorization: Bearer $AGY_GUARD_VIEWER_TOKEN" ${maskOrigin(origin, masked)}/metrics`),
      ),
    ),
  );
}
