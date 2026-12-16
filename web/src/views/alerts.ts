// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 8: Alerts & Audit — filterable alerts, tamper-evident SHA-256 audit ledger
// with chain verification, and redacted diagnostic export panel.

import { downloadText, el, toCsv } from "../dom.js";
import { fmtDateTime, fmtHash, fmtJson, fmtNum, fmtRelative, maskText, titleCase } from "../format.js";
import { icon } from "../icons.js";
import { applyTone, toneForSeverity } from "../polarity.js";
import type { ViewContext } from "../state.js";
import type { AlertState } from "../types.js";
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
  toggleSwitch,
} from "../ui.js";

export function renderAlerts(container: HTMLElement, ctx: ViewContext): void {
  const isAdmin = ctx.isAdmin();
  const masked = ctx.state.prefs.privacyMask;
  const host = ctx.state.snapshot?.host.hostname;
  const user = ctx.state.snapshot?.host.username;
  const alertsResp = ctx.state.alerts;
  const af = ctx.state.alertFilters;

  if (alertsResp) {
    const c = alertsResp.counts;
    container.appendChild(
      el(
        "div",
        { cls: "grid-4" },
        kpiCard({ label: "Open alerts", readout: fmtNum(c.open_count), bindKey: "alerts.open_count", bindColor: "lower_is_better", tone: c.critical_open > 0 ? "crit" : c.open_count > 0 ? "warn" : "good", subLeft: `${c.critical_open} critical · ${c.warning_open} warning` }),
        kpiCard({ label: "Acknowledged", readout: fmtNum(c.ack_count), bindKey: "alerts.ack_count", bindColor: "lower_is_better", tone: "info" }),
        kpiCard({ label: "Muted", readout: fmtNum(c.muted_count), bindKey: "alerts.muted_count", bindColor: "lower_is_better", tone: "neutral" }),
        kpiCard({ label: "Resolved", readout: fmtNum(c.resolved_count), bindKey: "alerts.resolved_count", bindColor: "pass_rate", tone: "good" }),
      ),
    );
  }

  const makeSelect = (
    aria: string,
    current: string,
    options: ReadonlyArray<readonly [string, string]>,
    onChange: (val: string) => void,
  ): HTMLSelectElement =>
    el(
      "select",
      {
        cls: "select select-sm",
        attrs: { "aria-label": aria },
        on: { change: (_ev, target) => onChange(target.value) },
      },
      ...options.map(([id, lbl]) => {
        const opt = el("option", { text: lbl, attrs: { value: id } });
        opt.selected = current === id;
        return opt;
      }),
    );

  const transition = async (alertId: string, state: AlertState, muteMinutes?: number): Promise<void> => {
    try {
      await ctx.api.setAlertState(alertId, state, muteMinutes);
      ctx.toast({ title: `Alert ${state}`, tone: "info" });
      await ctx.refreshView("alerts");
    } catch (err) {
      ctx.toast({ title: "Could not update alert", message: formatError(err), tone: "crit" });
    }
  };

  const categories = Array.from(new Set((alertsResp?.alerts ?? []).map((a) => a.category))).sort();
  if (af.category && !categories.includes(af.category)) categories.unshift(af.category);

  const alertList = !alertsResp
    ? loadingState("Loading alerts...")
    : alertsResp.alerts.length === 0
      ? emptyState("No alerts match these filters", "Everything matching your selection is quiet.", "check")
      : el(
          "div",
          { cls: "stack-sm" },
          ...alertsResp.alerts.map((a) => {
            const tone = a.state === "resolved" ? "good" : toneForSeverity(a.severity);
            const item = el(
              "article",
              { cls: "alert-item" },
              el(
                "div",
                { cls: "row-between" },
                el(
                  "div",
                  { cls: "row-wrap" },
                  pill(titleCase(a.severity), toneForSeverity(a.severity), { small: true }),
                  pill(titleCase(a.state), toneForSeverity(a.state), { small: true }),
                  el("strong", { text: maskText(a.title, masked, host, user) }),
                  el("span", { cls: "xsmall muted mono", text: `${titleCase(a.category)} · ×${a.occurrence_count}` }),
                ),
                el("span", { cls: "xsmall muted", text: `Last seen ${fmtRelative(a.last_seen_ms)}` }),
              ),
              el("div", { cls: "small", text: maskText(a.summary, masked, host, user) }),
              a.remediation_hint
                ? el("div", { cls: "xsmall muted", text: `Suggested action: ${maskText(a.remediation_hint, masked, host, user)}` })
                : null,
              el(
                "div",
                { cls: "row-between" },
                el(
                  "div",
                  { cls: "row-wrap" },
                  a.state === "open"
                    ? adminButton(isAdmin, "Acknowledge", { cls: "btn btn-xs", onClick: () => void transition(a.alert_id, "acknowledged") })
                    : null,
                  a.state !== "muted" && a.state !== "resolved"
                    ? adminButton(isAdmin, "Mute 1h", { cls: "btn btn-xs", onClick: () => void transition(a.alert_id, "muted", 60) })
                    : null,
                  a.state !== "muted" && a.state !== "resolved"
                    ? adminButton(isAdmin, "Mute 24h", { cls: "btn btn-xs", onClick: () => void transition(a.alert_id, "muted", 1440) })
                    : null,
                  a.state !== "resolved"
                    ? adminButton(isAdmin, "Resolve", { cls: "btn btn-xs", onClick: () => void transition(a.alert_id, "resolved") })
                    : adminButton(isAdmin, "Reopen", { cls: "btn btn-xs", onClick: () => void transition(a.alert_id, "open") }),
                ),
                el("span", { cls: "xsmall muted mono", text: `First seen ${fmtDateTime(a.first_seen_ms)}` }),
              ),
              el(
                "details",
                { cls: "disclosure" },
                el("summary", undefined, el("span", { cls: "xsmall", text: "Evidence JSON" }), el("span", { cls: "xsmall muted mono", text: a.alert_id })),
                codeBlock(maskText(fmtJson(a.evidence_json), masked, host, user)),
              ),
            );
            applyTone(item, tone);
            return item;
          }),
        );

  container.appendChild(
    card(
      {
        title: "Alerts",
        subtitle: "Deduplicated by fingerprint. Transition states are appended to the audit ledger.",
        iconName: "alerts",
        actions: [
          makeSelect(
            "Filter by state",
            af.state,
            [
              ["", "All states"],
              ["open", "Open"],
              ["acknowledged", "Acknowledged"],
              ["muted", "Muted"],
              ["resolved", "Resolved"],
            ],
            (val) => {
              af.state = val;
              void ctx.refreshView("alerts");
            },
          ),
          makeSelect(
            "Filter by severity",
            af.severity,
            [
              ["", "All severities"],
              ["critical", "Critical"],
              ["warning", "Warning"],
              ["info", "Info"],
            ],
            (val) => {
              af.severity = val;
              void ctx.refreshView("alerts");
            },
          ),
          makeSelect(
            "Filter by category",
            af.category,
            [["", "All categories"], ...categories.map((c) => [c, titleCase(c)] as const)],
            (val) => {
              af.category = val;
              void ctx.refreshView("alerts");
            },
          ),
        ],
      },
      alertList,
    ),
  );

  // 2. Diagnostic Export Panel + Audit Chain Verification
  const av = ctx.state.auditVerify;
  const verifyCard = card(
    {
      title: "Audit chain integrity",
      subtitle: "Verifies every append-only SHA-256 hash link from genesis to head.",
      iconName: "shield",
      actions: [
        el(
          "button",
          {
            cls: "btn btn-sm btn-primary",
            attrs: { type: "button" },
            on: {
              click: async () => {
                try {
                  ctx.state.auditVerify = await ctx.api.verifyAudit();
                  ctx.toast({
                    title: ctx.state.auditVerify.valid ? "Audit chain valid" : "Audit chain broken",
                    message: `Checked ${ctx.state.auditVerify.checked_entries} entries.`,
                    tone: ctx.state.auditVerify.valid ? "good" : "crit",
                  });
                  ctx.rerender();
                } catch (err) {
                  ctx.toast({ title: "Verification failed", message: formatError(err), tone: "crit" });
                }
              },
            },
          },
          icon("check", "icon-sm"),
          "Verify SHA-256 chain",
        ),
      ],
    },
    av
      ? el(
          "div",
          { cls: "stack-sm" },
          notice(
            av.valid ? "good" : "crit",
            av.valid ? "Chain verified intact" : `Chain broken at seq #${av.broken_seq ?? "?"}`,
            av.reason ? maskText(av.reason, masked, host, user) : `Verified ${fmtNum(av.checked_entries)} sequential entries.`,
          ),
          kvGrid([
            { key: "Status", val: av.valid ? "Valid" : "Invalid", tone: av.valid ? "good" : "crit" },
            { key: "Checked entries", val: fmtNum(av.checked_entries), mono: true },
            { key: "Head hash", val: fmtHash(av.head_hash, 16), mono: true, title: av.head_hash },
            { key: "Broken seq", val: av.broken_seq !== null ? String(av.broken_seq) : "None", mono: true },
          ]),
        )
      : emptyState("Not verified yet", "Run verification to check the full SHA-256 ledger chain.", "shield"),
  );

  const lastExp = ctx.state.lastExportSha;
  const exportCard = card(
    {
      title: "Diagnostic export",
      subtitle: "Download a shareable bundle with an X-Report-SHA256 integrity header.",
      iconName: "download",
    },
    toggleSwitch(
      ctx.state.exportRedact,
      "Redact home directory, hostname, and username",
      (next) => {
        ctx.state.exportRedact = next;
        ctx.rerender();
      },
    ),
    el(
      "div",
      { cls: "row-wrap" },
      el("button", { cls: "btn btn-sm btn-primary", attrs: { type: "button" }, on: { click: () => void ctx.runExport("markdown", ctx.state.exportRedact) } }, icon("download", "icon-sm"), "Markdown"),
      el("button", { cls: "btn btn-sm", attrs: { type: "button" }, on: { click: () => void ctx.runExport("json", ctx.state.exportRedact) } }, icon("download", "icon-sm"), "JSON"),
      el("button", { cls: "btn btn-sm", attrs: { type: "button" }, on: { click: () => void ctx.runExport("csv", ctx.state.exportRedact) } }, icon("download", "icon-sm"), "CSV"),
      el("button", { cls: "btn btn-sm", attrs: { type: "button" }, on: { click: () => void ctx.runExport("markdown", ctx.state.exportRedact, true) } }, icon("copy", "icon-sm"), "Copy Markdown summary"),
    ),
    lastExp
      ? el(
          "div",
          { cls: "kv-item" },
          el("span", { cls: "kv-key", text: `Last export (${lastExp.filename}) · X-Report-SHA256` }),
          el("span", { cls: "mono xsmall break-all", text: lastExp.sha256 }),
        )
      : null,
  );

  container.appendChild(el("div", { cls: "grid-2" }, verifyCard, exportCard));

  // 3. Audit Ledger Table
  const audit = ctx.state.audit;
  container.appendChild(
    card(
      {
        title: `Tamper-evident audit ledger${audit ? ` (${fmtNum(audit.total_entries)})` : ""}`,
        subtitle: "Every process signal, policy change, quarantine, restore, and alert transition.",
        iconName: "lock",
        flush: Boolean(audit && audit.entries.length > 0),
        actions:
          audit && audit.entries.length > 0
            ? [
                el(
                  "button",
                  {
                    cls: "btn btn-xs",
                    attrs: { type: "button" },
                    on: {
                      click: () => {
                        const csv = toCsv(
                          ["seq", "created_at_ms", "actor", "action", "target", "outcome", "entry_hash"],
                          audit.entries.map((e) => [
                            e.seq,
                            e.created_at_ms,
                            maskText(e.actor, masked, host, user),
                            e.action,
                            maskText(e.target, masked, host, user),
                            e.outcome,
                            e.entry_hash,
                          ]),
                        );
                        downloadText("agy-guard-audit.csv", csv, "text/csv; charset=utf-8");
                      },
                    },
                  },
                  icon("download", "icon-sm"),
                  "CSV",
                ),
              ]
            : undefined,
      },
      !audit
        ? loadingState("Loading audit ledger...")
        : audit.entries.length === 0
          ? emptyState("No audit entries recorded yet")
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
                    el("th", { cls: "is-num", text: "Seq" }),
                    el("th", { text: "Time" }),
                    el("th", { text: "Actor" }),
                    el("th", { text: "Action" }),
                    el("th", { text: "Target" }),
                    el("th", { text: "Outcome" }),
                    el("th", { text: "SHA-256" }),
                  ),
                ),
                el(
                  "tbody",
                  undefined,
                  ...audit.entries.map((e) =>
                    el(
                      "tr",
                      undefined,
                      el("td", { cls: "is-num", text: String(e.seq) }),
                      el("td", { cls: "mono xsmall", text: fmtDateTime(e.created_at_ms) }),
                      el("td", { cls: "small", text: maskText(e.actor, masked, host, user) }),
                      el("td", { cls: "mono small is-primary", text: e.action }),
                      el("td", { cls: "mono xsmall break-all", text: maskText(e.target, masked, host, user), title: maskText(e.detail_json, masked, host, user) }),
                      el("td", undefined, pill(titleCase(e.outcome), toneForSeverity(e.outcome), { small: true })),
                      el("td", { cls: "mono xsmall", text: fmtHash(e.entry_hash, 12), title: e.entry_hash }),
                    ),
                  ),
                ),
              ),
            ),
    ),
  );
}
