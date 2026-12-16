// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// View 7: Guardrails & Cycling — global guard mode, Meeting Guard, editable
// 14-rule policy table, safe service cycling, and quarantine/rollback ledger.

import { el } from "../dom.js";
import { fmtBytes, fmtDateTime, fmtHash, maskPath, plural, titleCase } from "../format.js";
import { openProtectModeModal, openRestoreModal } from "../modals.js";
import { toneForSeverity } from "../polarity.js";
import type { ViewContext } from "../state.js";
import type { ActionMode, GuardMode, PolicyRule, PolicyUpdateItem } from "../types.js";
import {
  ADMIN_REQUIRED_HINT,
  adminButton,
  card,
  emptyState,
  formatError,
  loadingState,
  notice,
  openConfirmModal,
  pill,
  segmented,
  toggleSwitch,
} from "../ui.js";

const ACTION_MODES: ReadonlyArray<readonly [ActionMode, string]> = [
  ["observe", "Observe"],
  ["notify", "Notify"],
  ["renice", "Lower priority"],
  ["pause", "Pause"],
  ["graceful_stop", "Graceful stop"],
];

function toDraft(rule: PolicyRule): PolicyUpdateItem {
  return {
    rule_id: rule.rule_id,
    enabled: Boolean(rule.enabled),
    warn_threshold: rule.warn_threshold,
    crit_threshold: rule.crit_threshold,
    action_mode: rule.action_mode,
    cooldown_sec: rule.cooldown_sec,
    sustain_sec: rule.sustain_sec,
  };
}

function isRuleDirty(orig: PolicyRule, draft: PolicyUpdateItem): boolean {
  return (
    Boolean(orig.enabled) !== draft.enabled ||
    orig.warn_threshold !== draft.warn_threshold ||
    orig.crit_threshold !== draft.crit_threshold ||
    orig.action_mode !== draft.action_mode ||
    orig.cooldown_sec !== draft.cooldown_sec ||
    orig.sustain_sec !== draft.sustain_sec
  );
}

interface CycleCandidate {
  pid: number;
  label: string;
  tag: string;
  tone: "crit" | "warn" | "info" | "neutral";
  detail: string;
}

function collectCycleCandidates(ctx: ViewContext): CycleCandidate[] {
  const map = new Map<number, CycleCandidate>();
  for (const d of ctx.state.antigravity?.daemons ?? []) {
    if (!d.alive) continue;
    const isVuln = d.status === "vulnerable_live";
    const isStale = d.status === "stale_binary";
    map.set(d.pid, {
      pid: d.pid,
      label: `language_server (${ctx.mask(d.profile)})`,
      tag: isVuln ? "Vulnerable" : isStale ? "Stale binary" : "Live daemon",
      tone: isVuln ? "crit" : isStale ? "warn" : "info",
      detail: `v${d.ls_version ?? "?"} · ${fmtBytes(d.footprint_bytes)} · ${fmtBytes(d.phys_written_bytes)} written`,
    });
  }
  const snap = ctx.state.snapshot;
  const pool = [...(snap?.top_writers ?? []), ...(snap?.top_memory ?? [])];
  for (const p of pool) {
    if (p.is_protected || p.pid <= 1 || map.has(p.pid)) continue;
    map.set(p.pid, {
      pid: p.pid,
      label: p.name,
      tag: p.is_stale_binary ? "Stale" : p.is_orphan ? "Orphan" : p.app_group,
      tone: p.is_stale_binary || p.is_orphan ? "warn" : "neutral",
      detail: `${fmtBytes(p.footprint_bytes)} · ${fmtBytes(p.phys_written_bytes)} written`,
    });
  }
  return Array.from(map.values());
}

export function renderGuardrails(container: HTMLElement, ctx: ViewContext): void {
  const pol = ctx.state.policies;
  const isAdmin = ctx.isAdmin();
  const masked = ctx.state.prefs.privacyMask;

  if (!pol) {
    container.appendChild(card({ title: "Guardrails & cycling" }, loadingState("Loading guardrail policies...")));
    return;
  }

  const applyMode = async (mode: GuardMode): Promise<void> => {
    try {
      ctx.state.policies = await ctx.api.updatePolicies({ guard_mode: mode });
      ctx.toast({ title: `Guard mode: ${titleCase(mode)}`, tone: mode === "protect" ? "warn" : "good" });
      ctx.rerender();
    } catch (err) {
      ctx.toast({ title: "Could not change guard mode", message: formatError(err), tone: "crit" });
    }
  };

  // 1. Global Mode + Meeting Guard
  container.appendChild(
    el(
      "div",
      { cls: "grid-2" },
      card(
        {
          title: "Global guard mode",
          subtitle: "Controls whether threshold breaches only notify, log dry-runs, or act on non-protected processes.",
          iconName: "guardrails",
          actions: [
            pill(
              titleCase(pol.guard_mode),
              pol.guard_mode === "protect" ? "crit" : pol.guard_mode === "dry_run" ? "warn" : "good",
              { small: true },
            ),
          ],
        },
        segmented<GuardMode>(
          [
            { id: "observe", label: "Observe", title: "Never signals processes" },
            { id: "dry_run", label: "Dry-Run", tone: "warn", title: "Records planned actions without signaling" },
            { id: "protect", label: "Protect", tone: "crit", title: "Runs configured rule actions after sustain window" },
          ],
          pol.guard_mode,
          (next) => {
            if (next === "protect") {
              openProtectModeModal(() => applyMode("protect"));
            } else {
              void applyMode(next);
            }
          },
          { disabled: !isAdmin, disabledReason: ADMIN_REQUIRED_HINT, ariaLabel: "Global guard mode" },
        ),
        el("div", {
          cls: "xsmall muted",
          text:
            pol.guard_mode === "observe"
              ? "Observe mode is active: alerts are recorded and no process is ever signaled."
              : pol.guard_mode === "dry_run"
                ? "Dry-Run mode is active: matching rules log dry_run audit entries without sending signals."
                : "Protect mode is active: enabled rules execute their action on eligible user-owned processes after sustain and cooldown.",
        }),
      ),
      card(
        {
          title: "Meeting & focus guard",
          subtitle: "Tightens CPU, memory, and per-process write-rate thresholds by 0.75x during calls or presentations.",
          iconName: "focus",
          actions: [pill(pol.meeting_guard ? "Active (0.75x)" : "Off", pol.meeting_guard ? "info" : "neutral", { small: true })],
        },
        toggleSwitch(
          pol.meeting_guard,
          "Enable tighter thresholds (0.75x)",
          async (next) => {
            try {
              ctx.state.policies = await ctx.api.updatePolicies({ meeting_guard: next });
              ctx.toast({ title: next ? "Meeting Guard enabled" : "Meeting Guard disabled", tone: "info" });
              ctx.rerender();
            } catch (err) {
              ctx.toast({ title: "Update failed", message: formatError(err), tone: "crit" });
            }
          },
          { disabled: !isAdmin, title: !isAdmin ? ADMIN_REQUIRED_HINT : undefined },
        ),
      ),
    ),
  );

  // 2. Editable 14-rule Policy Table
  const drafts = ctx.state.policyDrafts;
  const dirtyItems: PolicyUpdateItem[] = [];
  for (const r of pol.policies) {
    const d = drafts.get(r.rule_id);
    if (d && isRuleDirty(r, d)) dirtyItems.push(d);
  }

  const updateDraft = (rule: PolicyRule, patch: Partial<PolicyUpdateItem>): void => {
    const cur = drafts.get(rule.rule_id) ?? toDraft(rule);
    const next = { ...cur, ...patch };
    if (isRuleDirty(rule, next)) drafts.set(rule.rule_id, next);
    else drafts.delete(rule.rule_id);
    ctx.rerender();
  };

  container.appendChild(
    card(
      {
        title: `Threshold policy rules (${pol.policies.length})`,
        subtitle: "Changes are saved diff-only to avoid unnecessary SQLite writes.",
        iconName: "sliders",
        flush: true,
        actions: [
          dirtyItems.length > 0 ? pill(`${dirtyItems.length} unsaved`, "warn", { small: true }) : null,
          dirtyItems.length > 0
            ? el("button", {
                cls: "btn btn-sm",
                text: "Discard",
                attrs: { type: "button" },
                on: {
                  click: () => {
                    drafts.clear();
                    ctx.rerender();
                  },
                },
              })
            : null,
          adminButton(isAdmin, "Save policies", {
            cls: "btn btn-sm btn-primary",
            disabled: dirtyItems.length === 0,
            disabledReason: "No unsaved edits",
            onClick: async () => {
              try {
                ctx.state.policies = await ctx.api.updatePolicies({ policies: dirtyItems });
                drafts.clear();
                ctx.toast({ title: `Saved ${plural(dirtyItems.length, "policy rule")}`, tone: "good" });
                ctx.rerender();
              } catch (err) {
                ctx.toast({ title: "Could not save policies", message: formatError(err), tone: "crit" });
              }
            },
          }),
        ],
      },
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
              el("th", { text: "On" }),
              el("th", { text: "Rule" }),
              el("th", { cls: "is-num", text: "Warn" }),
              el("th", { cls: "is-num", text: "Crit" }),
              el("th", { text: "Unit" }),
              el("th", { text: "Action" }),
              el("th", { cls: "is-num", text: "Sustain (s)" }),
              el("th", { cls: "is-num", text: "Cooldown (s)" }),
            ),
          ),
          el(
            "tbody",
            undefined,
            ...pol.policies.map((rule) => {
              const d = drafts.get(rule.rule_id) ?? toDraft(rule);
              const dirty = isRuleDirty(rule, d);
              const numInput = (val: number, aria: string, field: "warn_threshold" | "crit_threshold" | "sustain_sec" | "cooldown_sec") => {
                const inp = el("input", {
                  cls: "input input-sm input-num",
                  attrs: { type: "number", step: "any", min: 0, disabled: !isAdmin, "aria-label": `${rule.label} ${aria}` },
                  on: {
                    change: (_ev, target) => {
                      const parsed = Number(target.value);
                      if (Number.isFinite(parsed) && parsed >= 0) {
                        updateDraft(rule, { [field]: parsed });
                      }
                    },
                  },
                });
                inp.value = String(val);
                return inp;
              };
              const sel = el(
                "select",
                {
                  cls: "select select-sm",
                  attrs: { disabled: !isAdmin, "aria-label": `${rule.label} action` },
                  on: {
                    change: (_ev, target) => updateDraft(rule, { action_mode: target.value as ActionMode }),
                  },
                },
                ...ACTION_MODES.map(([id, lbl]) => {
                  const opt = el("option", { text: lbl, attrs: { value: id } });
                  opt.selected = d.action_mode === id;
                  return opt;
                }),
              );
              return el(
                "tr",
                { cls: dirty ? "is-dirty" : undefined },
                el(
                  "td",
                  undefined,
                  toggleSwitch(d.enabled, "", (next) => updateDraft(rule, { enabled: next }), {
                    disabled: !isAdmin,
                    ariaLabel: `Enable ${rule.label}`,
                  }),
                ),
                el(
                  "td",
                  { cls: "is-primary" },
                  el("div", { text: rule.label }),
                  el("div", { cls: "xsmall muted", text: titleCase(rule.category) }),
                ),
                el("td", { cls: "is-num" }, numInput(d.warn_threshold, "warning threshold", "warn_threshold")),
                el("td", { cls: "is-num" }, numInput(d.crit_threshold, "critical threshold", "crit_threshold")),
                el("td", { cls: "mono xsmall muted", text: rule.unit === "C" ? "°C" : rule.unit }),
                el("td", undefined, sel),
                el("td", { cls: "is-num" }, numInput(d.sustain_sec, "sustain seconds", "sustain_sec")),
                el("td", { cls: "is-num" }, numInput(d.cooldown_sec, "cooldown seconds", "cooldown_sec")),
              );
            }),
          ),
        ),
      ),
    ),
  );

  // 3. Safe Service Cycling
  const candidates = collectCycleCandidates(ctx);
  const selectedPids = Array.from(ctx.state.selectedCyclePids);
  const pf = ctx.state.cyclePreflight;

  const pidInput = el("input", {
    cls: "input input-sm input-num",
    attrs: { type: "number", min: 2, placeholder: "PID", "aria-label": "Add PID to cycle" },
  });

  const runCycle = async (dryRun: boolean): Promise<void> => {
    const pids = (pf ? pf.plans.filter((p) => p.eligible).map((p) => p.pid) : selectedPids);
    if (pids.length === 0) return;
    const res = await ctx.api.cycleExecute({
      pids,
      dry_run: dryRun,
      force_if_busy: ctx.state.cycleForceIfBusy,
      reason: dryRun ? "UI dry-run cycle" : "UI graceful cycle",
    });
    const okCount = res.results.filter((r) => r.ok).length;
    ctx.toast({
      title: dryRun ? `Dry-run cycle: ${okCount}/${res.results.length} ok` : `Cycled ${okCount}/${res.results.length} ${res.results.length === 1 ? "process" : "processes"}`,
      message: res.results.map((r) => `PID ${r.pid}: ${ctx.mask(r.message)}`).join(" · "),
      tone: okCount === res.results.length ? (dryRun ? "info" : "good") : "warn",
    });
    if (!dryRun) {
      ctx.state.cyclePreflight = null;
      ctx.state.cycleForceIfBusy = false;
      ctx.state.selectedCyclePids.clear();
      await ctx.refreshView("guardrails");
    }
  };

  container.appendChild(
    card(
      {
        title: "Safe service cycling",
        subtitle: "Checks active WAL files, hot task logs, cooldowns, and safety interlocks before sending graceful SIGTERM (never SIGKILL).",
        iconName: "refresh",
        actions: [
          adminButton(isAdmin, `Run preflight (${selectedPids.length})`, {
            cls: "btn btn-sm btn-primary",
            disabled: selectedPids.length === 0,
            disabledReason: "Select at least one PID",
            onClick: async () => {
              try {
                ctx.state.cyclePreflight = await ctx.api.cyclePreflight(selectedPids);
                ctx.rerender();
              } catch (err) {
                ctx.toast({ title: "Preflight failed", message: formatError(err), tone: "crit" });
              }
            },
          }),
        ],
      },
      candidates.length > 0
        ? el(
            "div",
            { cls: "chip-row" },
            ...candidates.map((c) => {
              const chosen = ctx.state.selectedCyclePids.has(c.pid);
              return el(
                "button",
                {
                  cls: chosen ? "chip is-active" : "chip",
                  title: c.detail,
                  attrs: { type: "button", "aria-pressed": String(chosen) },
                  on: {
                    click: () => {
                      if (chosen) ctx.state.selectedCyclePids.delete(c.pid);
                      else ctx.state.selectedCyclePids.add(c.pid);
                      ctx.state.cyclePreflight = null;
                      ctx.rerender();
                    },
                  },
                },
                `${c.label} #${c.pid}`,
                pill(c.tag, c.tone, { small: true }),
              );
            }),
          )
        : el("div", { cls: "small muted", text: "No candidate processes detected yet. Add a PID below or run an Antigravity scan." }),
      el(
        "div",
        { cls: "row-wrap" },
        pidInput,
        el("button", {
          cls: "btn btn-sm",
          text: "Add PID",
          attrs: { type: "button" },
          on: {
            click: () => {
              const n = Number.parseInt(pidInput.value, 10);
              if (Number.isFinite(n) && n >= 2) {
                ctx.state.selectedCyclePids.add(n);
                ctx.state.cyclePreflight = null;
                pidInput.value = "";
                ctx.rerender();
              }
            },
          },
        }),
        selectedPids.length > 0
          ? el("span", { cls: "mono xsmall muted", text: `Selected: ${selectedPids.join(", ")}` })
          : null,
      ),
      pf
        ? el(
            "div",
            { cls: "stack-sm" },
            notice(
              pf.active_hot_logs > 0 ? "warn" : "info",
              `Preflight checked ${fmtDateTime(pf.checked_at_ms)}`,
              `Active hot logs: ${pf.active_hot_logs} · Active WAL: ${fmtBytes(pf.active_wal_bytes)}`,
            ),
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
                    el("th", { text: "Eligible" }),
                    el("th", { text: "Busy / blocked reason" }),
                    el("th", { cls: "is-num", text: "Cooldown" }),
                    el("th", { text: "Recommended" }),
                  ),
                ),
                el(
                  "tbody",
                  undefined,
                  ...pf.plans.map((pl) =>
                    el(
                      "tr",
                      undefined,
                      el("td", { cls: "mono is-primary", text: `${pl.name} (${pl.pid})${pl.ls_version ? ` v${pl.ls_version}` : ""}` }),
                      el(
                        "td",
                        undefined,
                        pill(
                          !pl.eligible ? "Blocked" : pl.busy ? "Busy" : "Ready",
                          !pl.eligible ? "crit" : pl.busy ? "warn" : "good",
                          { small: true },
                        ),
                      ),
                      el("td", {
                        cls: "small",
                        text: pl.blocked_reason || (pl.busy_reasons.length > 0 ? pl.busy_reasons.join("; ") : "Clear"),
                      }),
                      el("td", { cls: "is-num", text: `${pl.cooldown_remaining_sec}s` }),
                      el("td", { cls: "small", text: pl.recommended_action }),
                    ),
                  ),
                ),
              ),
            ),
            el(
              "div",
              { cls: "row-between" },
              toggleSwitch(ctx.state.cycleForceIfBusy, "Allow cycling busy processes", (next) => {
                ctx.state.cycleForceIfBusy = next;
              }),
              el(
                "div",
                { cls: "row" },
                adminButton(isAdmin, "Dry-run cycle", {
                  cls: "btn btn-sm",
                  disabled: !pf.plans.some((p) => p.eligible),
                  onClick: () => void runCycle(true).catch((err) => ctx.toast({ title: "Dry-run failed", message: formatError(err), tone: "crit" })),
                }),
                adminButton(isAdmin, "Cycle gracefully", {
                  cls: "btn btn-sm btn-danger",
                  disabled: !pf.plans.some((p) => p.eligible),
                  onClick: () =>
                    openConfirmModal({
                      title: "Send graceful SIGTERM?",
                      message: "Eligible selected processes will receive SIGTERM so they can flush state and exit. SIGKILL is never sent automatically.",
                      approveLabel: "Cycle gracefully",
                      danger: true,
                      onApprove: () => runCycle(false),
                    }),
                }),
              ),
            ),
          )
        : null,
    ),
  );

  // 4. Quarantine & Rollback
  const qItems = ctx.state.quarantine?.items ?? [];
  container.appendChild(
    card(
      {
        title: `Quarantine & rollback (${qItems.length})`,
        subtitle: "Every quarantined file and workspace backup keeps its SHA-256 receipt for verified restore.",
        iconName: "undo",
        flush: qItems.length > 0,
      },
      qItems.length === 0
        ? emptyState("Quarantine is empty", "Archived task logs, dead descriptors, and config backups appear here.", "check")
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
                  el("th", { text: "Kind" }),
                  el("th", { text: "Original path" }),
                  el("th", { cls: "is-num", text: "Original" }),
                  el("th", { cls: "is-num", text: "Saved" }),
                  el("th", { text: "SHA-256" }),
                  el("th", { text: "Status" }),
                  el("th", { text: "Created" }),
                  el("th", { text: "Action" }),
                ),
              ),
              el(
                "tbody",
                undefined,
                ...qItems.map((it) => {
                  const saved = Math.max(0, it.original_bytes - it.archive_bytes);
                  return el(
                    "tr",
                    undefined,
                    el("td", undefined, pill(titleCase(it.item_kind), "neutral", { small: true })),
                    el("td", { cls: "mono xsmall break-all", text: maskPath(it.original_path, masked) }),
                    el("td", { cls: "is-num", text: fmtBytes(it.original_bytes) }),
                    el("td", { cls: "is-num", text: Boolean(it.compressed) ? `${fmtBytes(saved)} (gz)` : "—" }),
                    el("td", { cls: "mono xsmall", text: fmtHash(it.sha256_hex, 12), title: it.sha256_hex }),
                    el("td", undefined, pill(titleCase(it.status), toneForSeverity(it.status), { small: true })),
                    el("td", { cls: "xsmall muted", text: fmtDateTime(it.created_at_ms) }),
                    el(
                      "td",
                      undefined,
                      adminButton(isAdmin, "Restore", {
                        cls: "btn btn-xs",
                        iconName: "undo",
                        disabled: it.status !== "quarantined",
                        disabledReason: `Item is already ${it.status}`,
                        onClick: () => openRestoreModal(ctx, it, () => ctx.refreshView("guardrails")),
                      }),
                    ),
                  );
                }),
              ),
            ),
          ),
    ),
  );
}
