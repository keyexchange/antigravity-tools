// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Reusable accessible UI primitives: cards, pills, meters, toasts, focus-trapped
// modals, slide-over drawers, command palette, and keyboard shortcuts overlay.

import { ApiError } from "./api.js";
import { clear, copyText, el, type Child } from "./dom.js";
import { clamp } from "./format.js";
import { icon, type IconName } from "./icons.js";
import { applyMetricBinding, applyTone } from "./polarity.js";
import { fuzzyScore, type ToastOptions } from "./state.js";
import type { BindColor, Tone } from "./types.js";

export const ADMIN_REQUIRED_HINT = "Requires admin token";

export function formatError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 429 && err.retryAfterSec) {
      return `${err.message} Retry after ${err.retryAfterSec}s.`;
    }
    return err.message;
  }
  if (err instanceof Error && err.message) return err.message;
  return "Unexpected error while contacting the local service.";
}

export function pill(
  label: string,
  tone: Tone = "neutral",
  opts?: { small?: boolean; bind?: string; bindColor?: BindColor; title?: string },
): HTMLElement {
  const node = el(
    "span",
    {
      cls: opts?.small ? "pill pill-sm" : "pill",
      title: opts?.title,
    },
    el("span", { cls: "pill-glyph", attrs: { "aria-hidden": "true" } }),
    el("span", { text: label }),
  );
  if (opts?.bind && opts.bindColor) {
    applyMetricBinding(node, opts.bind, opts.bindColor, tone);
  } else {
    applyTone(node, tone);
  }
  return node;
}

export function metricSpan(
  text: string,
  bindKey: string,
  bindColor: BindColor,
  tone: Tone,
  extraCls = "",
): HTMLElement {
  const node = el("span", {
    cls: `metric-readout tone-text${extraCls ? ` ${extraCls}` : ""}`,
    text,
  });
  applyMetricBinding(node, bindKey, bindColor, tone);
  return node;
}

export interface CardOptions {
  title?: string;
  subtitle?: string;
  iconName?: IconName;
  actions?: Child[];
  cls?: string;
  flush?: boolean;
  onClick?: () => void;
}

export function card(opts: CardOptions, ...children: Child[]): HTMLElement {
  const classes = ["card"];
  if (opts.flush) classes.push("card-flush");
  if (opts.onClick) classes.push("card-interactive");
  if (opts.cls) classes.push(opts.cls);

  const section = el("section", {
    cls: classes.join(" "),
    attrs: opts.onClick ? { role: "button", tabindex: 0 } : undefined,
    on: opts.onClick
      ? {
          click: () => opts.onClick?.(),
          keydown: (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              opts.onClick?.();
            }
          },
        }
      : undefined,
  });

  if (opts.title || opts.subtitle || (opts.actions && opts.actions.length > 0)) {
    const titleNode = opts.title
      ? el(
          "h2",
          { cls: "card-title" },
          opts.iconName ? icon(opts.iconName, "icon-sm muted") : null,
          opts.title,
        )
      : null;
    const subNode = opts.subtitle ? el("p", { cls: "card-sub", text: opts.subtitle }) : null;
    const head = el(
      "div",
      { cls: "card-head" },
      el("div", { cls: "grow" }, titleNode, subNode),
      opts.actions && opts.actions.length > 0
        ? el("div", { cls: "card-actions" }, ...opts.actions)
        : null,
    );
    section.appendChild(head);
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    section.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return section;
}

export interface KpiOptions {
  label: string;
  readout: string;
  bindKey: string;
  bindColor: BindColor;
  tone: Tone;
  badgeText?: string;
  subLeft?: string;
  subRight?: string;
  iconName?: IconName;
  sparkHost?: HTMLElement | null;
  toneValue?: boolean;
  onClick?: () => void;
}

export function kpiCard(opts: KpiOptions): HTMLElement {
  const valEl = el("div", {
    cls: opts.toneValue ? "kpi-val is-toned" : "kpi-val",
    text: opts.readout,
  });
  applyMetricBinding(valEl, opts.bindKey, opts.bindColor, opts.tone);

  const box = el(
    "section",
    {
      cls: opts.onClick ? "card kpi-card card-interactive" : "card kpi-card",
      attrs: opts.onClick ? { role: "button", tabindex: 0 } : undefined,
      on: opts.onClick
        ? {
            click: () => opts.onClick?.(),
            keydown: (ev) => {
              if (ev.key === "Enter" || ev.key === " ") {
                ev.preventDefault();
                opts.onClick?.();
              }
            },
          }
        : undefined,
    },
    el(
      "div",
      { cls: "kpi-top" },
      el(
        "span",
        { cls: "kpi-label" },
        opts.iconName ? icon(opts.iconName, "icon-sm") : null,
        opts.label,
      ),
      opts.badgeText ? pill(opts.badgeText, opts.tone, { small: true }) : null,
    ),
    el("div", { cls: "kpi-main" }, valEl, opts.sparkHost ?? null),
    opts.subLeft || opts.subRight
      ? el(
          "div",
          { cls: "kpi-sub" },
          el("span", { text: opts.subLeft ?? "" }),
          opts.subRight ? el("span", { cls: "mono", text: opts.subRight }) : null,
        )
      : null,
  );
  applyTone(box, opts.tone);
  return box;
}

export interface KvEntry {
  key: string;
  val: string;
  tone?: Tone;
  bindKey?: string;
  bindColor?: BindColor;
  mono?: boolean;
  title?: string;
}

export function kvGrid(entries: readonly KvEntry[], extraCls = ""): HTMLElement {
  const grid = el("div", { cls: extraCls ? `kv-grid ${extraCls}` : "kv-grid" });
  for (const item of entries) {
    const valNode = el("div", {
      cls: `kv-val${item.mono ? " mono" : ""}${item.tone ? " tone-text" : ""}`,
      text: item.val,
      title: item.title ?? item.val,
    });
    if (item.bindKey && item.bindColor && item.tone) {
      applyMetricBinding(valNode, item.bindKey, item.bindColor, item.tone);
    } else if (item.tone) {
      applyTone(valNode, item.tone);
    }
    grid.appendChild(el("div", { cls: "kv-item", title: item.title }, el("div", { cls: "kv-key", text: item.key }), valNode));
  }
  return grid;
}

export interface MeterMarker {
  at: number;
  crit?: boolean;
  label?: string;
}

export function meter(
  pctVal: number | null | undefined,
  tone: Tone = "info",
  opts?: { size?: "sm" | "md" | "lg"; markers?: readonly MeterMarker[]; maxPct?: number },
): HTMLElement {
  const maxPct = opts?.maxPct ?? 100;
  const safePct = typeof pctVal === "number" && Number.isFinite(pctVal) ? clamp((pctVal / maxPct) * 100, 0, 100) : 0;
  const sizeCls = opts?.size === "sm" ? " meter-sm" : opts?.size === "lg" ? " meter-lg" : "";
  const fill = el("div", { cls: "meter-fill", styles: { width: `${safePct.toFixed(1)}%` } });
  const wrap = el(
    "div",
    {
      cls: `meter${sizeCls}`,
      attrs: {
        role: "progressbar",
        "aria-valuemin": 0,
        "aria-valuemax": maxPct,
        "aria-valuenow": Math.round(typeof pctVal === "number" && Number.isFinite(pctVal) ? pctVal : 0),
      },
    },
    el("div", { cls: "meter-clip" }, fill),
  );
  applyTone(wrap, tone);
  if (opts?.markers) {
    for (const mk of opts.markers) {
      const pos = clamp((mk.at / maxPct) * 100, 0, 100);
      wrap.appendChild(
        el("span", {
          cls: mk.crit ? "meter-mark is-crit" : "meter-mark",
          title: mk.label ?? `${mk.at}%`,
          styles: { left: `${pos.toFixed(1)}%` },
        }),
      );
    }
  }
  return wrap;
}

export function notice(tone: Tone, title: string, detail?: string): HTMLElement {
  const iconName: IconName =
    tone === "crit" ? "crit" : tone === "warn" ? "warn" : tone === "good" ? "check" : "info";
  const box = el(
    "div",
    { cls: "notice", attrs: { role: tone === "crit" ? "alert" : "status" } },
    icon(iconName),
    el(
      "div",
      { cls: "grow" },
      el("strong", { text: title }),
      detail ? el("div", { cls: "small muted", text: detail }) : null,
    ),
  );
  applyTone(box, tone);
  return box;
}

export function emptyState(title: string, detail?: string, iconName: IconName = "info"): HTMLElement {
  return el(
    "div",
    { cls: "empty-state" },
    icon(iconName, "icon-lg faint"),
    el("div", { cls: "empty-title", text: title }),
    detail ? el("div", { text: detail }) : null,
  );
}

export function loadingState(label = "Loading..."): HTMLElement {
  return el(
    "div",
    { cls: "empty-state", attrs: { role: "status" } },
    el("div", { cls: "boot-ring", attrs: { "aria-hidden": "true" } }),
    el("div", { text: label }),
  );
}

export function codeBlock(text: string, onCopied?: (ok: boolean) => void): HTMLElement {
  const copyBtn = el(
    "button",
    {
      cls: "btn btn-xs code-copy",
      attrs: { type: "button", "aria-label": "Copy to clipboard" },
      on: {
        click: async () => {
          const ok = await copyText(text);
          copyBtn.textContent = ok ? "Copied" : "Copy failed";
          onCopied?.(ok);
          setTimeout(() => {
            if (typeof document === "undefined") return;
            copyBtn.replaceChildren(icon("copy", "icon-sm"), document.createTextNode("Copy"));
          }, 1500);
        },
      },
    },
    icon("copy", "icon-sm"),
    "Copy",
  );
  return el("div", { cls: "code-wrap" }, el("pre", { cls: "code-block", text }), copyBtn);
}

export function adminButton(
  isAdmin: boolean,
  label: string,
  opts: {
    cls?: string;
    iconName?: IconName;
    disabled?: boolean;
    disabledReason?: string;
    title?: string;
    type?: "button" | "submit";
    onClick?: (ev: MouseEvent, btn: HTMLButtonElement) => void;
  } = {},
): HTMLButtonElement {
  const blocked = !isAdmin || Boolean(opts.disabled);
  const hint = !isAdmin ? ADMIN_REQUIRED_HINT : opts.disabled ? opts.disabledReason : opts.title;
  return el(
    "button",
    {
      cls: opts.cls ?? "btn btn-sm",
      title: hint,
      attrs: {
        type: opts.type ?? "button",
        disabled: blocked,
      },
      on: opts.onClick
        ? {
            click: (ev, btn) => {
              if (!isAdmin || btn.disabled) return;
              opts.onClick?.(ev, btn);
            },
          }
        : undefined,
    },
    opts.iconName ? icon(opts.iconName, "icon-sm") : null,
    label,
  );
}

export interface SegOption<T extends string> {
  id: T;
  label: string;
  tone?: Tone;
  title?: string;
}

export function segmented<T extends string>(
  options: readonly SegOption<T>[],
  active: T,
  onChange: (next: T) => void,
  opts?: { disabled?: boolean; ariaLabel?: string; disabledReason?: string },
): HTMLElement {
  const wrap = el("div", {
    cls: "seg",
    attrs: { role: "group", "aria-label": opts?.ariaLabel ?? "Options" },
  });
  for (const item of options) {
    const isActive = item.id === active;
    const btn = el("button", {
      cls: isActive ? "seg-btn is-active" : "seg-btn",
      text: item.label,
      title: opts?.disabled ? opts.disabledReason : item.title,
      attrs: {
        type: "button",
        "aria-pressed": String(isActive),
        disabled: Boolean(opts?.disabled),
      },
      on: {
        click: () => {
          if (!opts?.disabled && item.id !== active) onChange(item.id);
        },
      },
    });
    if (item.tone) applyTone(btn, item.tone);
    wrap.appendChild(btn);
  }
  return wrap;
}

export function toggleSwitch(
  checked: boolean,
  label: string,
  onChange: (next: boolean) => void,
  opts?: { disabled?: boolean; title?: string; ariaLabel?: string },
): HTMLElement {
  const input = el("input", {
    attrs: {
      type: "checkbox",
      disabled: Boolean(opts?.disabled),
      "aria-label": opts?.ariaLabel ?? label,
    },
    on: {
      change: (_ev, target) => onChange(target.checked),
    },
  });
  input.checked = checked;
  return el(
    "label",
    { cls: "switch", title: opts?.title },
    input,
    el("span", { cls: "switch-track", attrs: { "aria-hidden": "true" } }),
    label ? el("span", { text: label }) : null,
  );
}

/* ---------- Toast Stack ---------- */

export class ToastManager {
  private readonly host: HTMLElement;
  private readonly timers = new Map<HTMLElement, ReturnType<typeof setTimeout>>();

  constructor(parent: HTMLElement = document.body) {
    this.host = el("div", { cls: "toast-stack", attrs: { "aria-live": "polite", role: "region", "aria-label": "Notifications" } });
    parent.appendChild(this.host);
  }

  private removeToast(node: HTMLElement): void {
    const timer = this.timers.get(node);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(node);
    }
    node.remove();
  }

  show(opts: ToastOptions): void {
    const tone = opts.tone ?? "info";
    while (this.host.children.length >= 5) {
      const oldest = this.host.firstElementChild as HTMLElement | null;
      if (!oldest) break;
      this.removeToast(oldest);
    }
    const dismiss = (): void => {
      this.removeToast(node);
    };
    const actions: Child[] = [];
    if (opts.actionLabel && opts.onAction) {
      const handler = opts.onAction;
      actions.push(
        el("button", {
          cls: "btn btn-xs",
          text: opts.actionLabel,
          attrs: { type: "button" },
          on: {
            click: () => {
              dismiss();
              handler();
            },
          },
        }),
      );
    }
    actions.push(
      el(
        "button",
        {
          cls: "btn btn-ghost btn-icon btn-sm",
          attrs: { type: "button", "aria-label": "Dismiss notification" },
          on: { click: dismiss },
        },
        icon("close", "icon-sm"),
      ),
    );
    const node = el(
      "div",
      { cls: "toast", attrs: { role: tone === "crit" ? "alert" : "status" } },
      el(
        "div",
        { cls: "grow" },
        el("div", { cls: "toast-title", text: opts.title }),
        opts.message ? el("div", { cls: "toast-msg", text: opts.message }) : null,
      ),
      el("div", { cls: "row" }, ...actions),
    );
    applyTone(node, tone);
    this.host.appendChild(node);

    const dur = opts.durationMs ?? 4500;
    if (dur > 0) {
      const timer = setTimeout(() => {
        this.timers.delete(node);
        node.remove();
      }, dur);
      this.timers.set(node, timer);
    }
  }

  clearAll(): void {
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
    clear(this.host);
  }

  destroy(): void {
    this.clearAll();
    this.host.remove();
  }
}

/* ---------- Focus Trap & Unified LIFO Overlay Stack ---------- */

const FOCUSABLE_SEL =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function isFocusableVisible(node: HTMLElement): boolean {
  if (node.hasAttribute("hidden") || node.getAttribute("aria-hidden") === "true") return false;
  if (node.style?.getPropertyValue("display") === "none") return false;
  if ("offsetParent" in node && node.offsetParent === null) {
    const pos =
      (typeof getComputedStyle === "function" ? getComputedStyle(node).getPropertyValue("position") : "") ||
      node.style?.getPropertyValue("position") ||
      "";
    if (pos !== "fixed") return false;
  }
  return true;
}

function trapFocus(container: HTMLElement, ev: KeyboardEvent): void {
  if (ev.key !== "Tab") return;
  const nodes = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SEL)).filter(isFocusableVisible);
  if (nodes.length === 0) {
    ev.preventDefault();
    return;
  }
  const first = nodes[0];
  const last = nodes[nodes.length - 1];
  const active = document.activeElement as HTMLElement | null;
  const inside = active !== null && nodes.includes(active);
  if (ev.shiftKey && (!inside || active === first)) {
    ev.preventDefault();
    last.focus();
  } else if (!ev.shiftKey && (!inside || active === last)) {
    ev.preventDefault();
    first.focus();
  }
}

function restoreFocus(prevFocus: HTMLElement | null): void {
  if (prevFocus?.isConnected) {
    prevFocus.focus?.();
  }
}

export type OverlayKind = "modal" | "drawer" | "palette";

export interface OverlayEntry {
  kind: OverlayKind;
  close: () => void;
  onKeyDown?: (ev: KeyboardEvent) => void;
}

const overlayStack: OverlayEntry[] = [];
let overlayKeyDoc: Document | null = null;

function handleOverlayKeyDown(ev: KeyboardEvent): void {
  const top = overlayStack[overlayStack.length - 1];
  if (!top) return;
  if (ev.key === "Escape") {
    ev.preventDefault();
    ev.stopPropagation();
    ev.stopImmediatePropagation?.();
    top.close();
    return;
  }
  top.onKeyDown?.(ev);
}

export function registerOverlay(entry: OverlayEntry): () => void {
  if (overlayKeyDoc !== document) {
    overlayKeyDoc?.removeEventListener("keydown", handleOverlayKeyDown);
    overlayStack.length = 0;
    overlayKeyDoc = document;
    document.addEventListener("keydown", handleOverlayKeyDown);
  }
  overlayStack.push(entry);
  return () => {
    const idx = overlayStack.indexOf(entry);
    if (idx !== -1) overlayStack.splice(idx, 1);
    if (overlayStack.length === 0 && overlayKeyDoc) {
      overlayKeyDoc.removeEventListener("keydown", handleOverlayKeyDown);
      overlayKeyDoc = null;
    }
  };
}

export function closeAllOverlays(): void {
  while (overlayStack.length > 0) {
    const top = overlayStack[overlayStack.length - 1];
    top.close();
    if (overlayStack[overlayStack.length - 1] === top) {
      overlayStack.pop();
    }
  }
  if (overlayKeyDoc) {
    overlayKeyDoc.removeEventListener("keydown", handleOverlayKeyDown);
    overlayKeyDoc = null;
  }
}

export function hasOpenOverlay(): boolean {
  return overlayStack.length > 0;
}

export function hasBlockingModal(): boolean {
  return overlayStack.some((entry) => entry.kind !== "palette");
}

/* ---------- Modal & Confirmation Dialog ---------- */

export interface ModalHandle {
  close: () => void;
  body: HTMLElement;
  footer: HTMLElement;
  dialog: HTMLElement;
}

export interface ModalOptions {
  title: string;
  size?: "sm" | "md" | "lg" | "xl";
  body?: Child[];
  footer?: Child[];
  onClose?: () => void;
}

let modalSeq = 0;

export function openModal(opts: ModalOptions): ModalHandle {
  modalSeq += 1;
  const titleId = `agy-modal-title-${modalSeq}`;
  const prevFocus = document.activeElement as HTMLElement | null;
  let closed = false;

  const sizeCls =
    opts.size === "sm"
      ? " modal-sm"
      : opts.size === "lg"
        ? " modal-lg"
        : opts.size === "xl"
          ? " modal-xl"
          : "";

  const body = el("div", { cls: "modal-body" }, ...(opts.body ?? []));
  const footer = el("div", { cls: "modal-foot" }, ...(opts.footer ?? []));

  let unregister: () => void = () => {};
  const close = (): void => {
    if (closed) return;
    closed = true;
    unregister();
    backdrop.remove();
    opts.onClose?.();
    restoreFocus(prevFocus);
  };

  const closeBtn = el(
    "button",
    {
      cls: "btn btn-ghost btn-icon btn-sm",
      attrs: { type: "button", "aria-label": "Close dialog" },
      on: { click: close },
    },
    icon("close"),
  );

  const dialog = el(
    "div",
    {
      cls: `modal-dialog${sizeCls}`,
      attrs: { role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, tabindex: -1 },
    },
    el("div", { cls: "modal-head" }, el("h2", { cls: "modal-title", id: titleId, text: opts.title }), closeBtn),
    body,
    footer,
  );

  const backdrop = el(
    "div",
    {
      cls: "modal-backdrop",
      on: {
        click: (ev) => {
          if (ev.target === backdrop) close();
        },
      },
    },
    dialog,
  );

  document.body.appendChild(backdrop);
  unregister = registerOverlay({
    kind: "modal",
    close,
    onKeyDown: (ev) => trapFocus(dialog, ev),
  });
  const firstFocusable = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SEL)).find(isFocusableVisible);
  (firstFocusable ?? dialog).focus();

  return { close, body, footer, dialog };
}

export interface ConfirmModalOptions {
  title: string;
  message: string;
  detail?: Child;
  approveLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  onApprove: () => void | Promise<void>;
}

export function openConfirmModal(opts: ConfirmModalOptions): ModalHandle {
  const errorSlot = el("div");
  const handle = openModal({
    title: opts.title,
    size: "sm",
    body: [el("p", { cls: "small", text: opts.message, styles: { margin: "0" } }), opts.detail ?? null, errorSlot],
  });
  const cancelBtn = el("button", {
    cls: "btn btn-sm",
    text: opts.cancelLabel ?? "Cancel",
    attrs: { type: "button" },
    on: { click: () => handle.close() },
  });
  const approveBtn = el("button", {
    cls: opts.danger ? "btn btn-sm btn-danger" : "btn btn-sm btn-primary",
    text: opts.approveLabel ?? "Continue",
    attrs: { type: "button" },
    on: {
      click: async () => {
        clear(errorSlot);
        approveBtn.disabled = true;
        try {
          await opts.onApprove();
          handle.close();
        } catch (err) {
          approveBtn.disabled = false;
          errorSlot.appendChild(notice("crit", "Action failed", formatError(err)));
        }
      },
    },
  });
  handle.footer.appendChild(cancelBtn);
  handle.footer.appendChild(approveBtn);
  return handle;
}

/* ---------- Slide-Over Drawer ---------- */

export interface DrawerHandle {
  close: () => void;
  headMeta: HTMLElement;
  body: HTMLElement;
  panel: HTMLElement;
}

export function openDrawer(title: string, subtitle: string, onClose?: () => void): DrawerHandle {
  const prevFocus = document.activeElement as HTMLElement | null;
  let closed = false;
  const headMeta = el(
    "div",
    { cls: "grow" },
    el("h2", { cls: "modal-title", text: title }),
    el("div", { cls: "xsmall muted mono", text: subtitle }),
  );
  const body = el("div", { cls: "drawer-body" });
  let unregister: () => void = () => {};
  const close = (): void => {
    if (closed) return;
    closed = true;
    unregister();
    backdrop.remove();
    onClose?.();
    restoreFocus(prevFocus);
  };
  const closeBtn = el(
    "button",
    {
      cls: "btn btn-ghost btn-icon btn-sm",
      attrs: { type: "button", "aria-label": "Close inspector" },
      on: { click: close },
    },
    icon("close"),
  );
  const panel = el(
    "aside",
    {
      cls: "drawer-panel",
      attrs: { role: "dialog", "aria-modal": "true", "aria-label": title, tabindex: -1 },
    },
    el("div", { cls: "drawer-head" }, headMeta, closeBtn),
    body,
  );
  const backdrop = el(
    "div",
    {
      cls: "drawer-backdrop",
      on: {
        click: (ev) => {
          if (ev.target === backdrop) close();
        },
      },
    },
    panel,
  );
  document.body.appendChild(backdrop);
  unregister = registerOverlay({
    kind: "drawer",
    close,
    onKeyDown: (ev) => trapFocus(panel, ev),
  });
  closeBtn.focus();
  return { close, headMeta, body, panel };
}

/* ---------- Command Palette ---------- */

export interface PaletteCommand {
  id: string;
  group: string;
  label: string;
  hint?: string;
  keywords?: string;
  iconName: IconName;
  shortcut?: string;
  disabled?: boolean;
  run: () => void | Promise<void>;
}

export function openCommandPalette(commands: readonly PaletteCommand[], onClose?: () => void): () => void {
  const prevFocus = document.activeElement as HTMLElement | null;
  let closed = false;
  let selectedIdx = 0;
  let filtered: PaletteCommand[] = [];

  const input = el("input", {
    cls: "palette-input",
    attrs: {
      type: "text",
      placeholder: "Jump to view, run action, or find a process by name or PID...",
      "aria-label": "Command search",
      autocomplete: "off",
    },
  });
  const list = el("div", { cls: "palette-list", attrs: { role: "listbox" } });

  let unregister: () => void = () => {};
  const close = (): void => {
    if (closed) return;
    closed = true;
    unregister();
    backdrop.remove();
    onClose?.();
    restoreFocus(prevFocus);
  };

  const execute = (cmd: PaletteCommand): void => {
    if (cmd.disabled) return;
    close();
    void cmd.run();
  };

  const renderList = (): void => {
    const q = input.value;
    const scored = commands
      .map((cmd) => ({
        cmd,
        score: fuzzyScore(q, `${cmd.label} ${cmd.group} ${cmd.hint ?? ""} ${cmd.keywords ?? ""}`),
      }))
      .filter((entry) => entry.score > 0);
    if (q.trim()) {
      scored.sort((a, b) => b.score - a.score);
    }
    filtered = scored.slice(0, 40).map((entry) => entry.cmd);
    if (selectedIdx >= filtered.length) selectedIdx = Math.max(0, filtered.length - 1);

    clear(list);
    if (filtered.length === 0) {
      list.appendChild(emptyState("No matching commands", "Try a view name, action, process name, or PID.", "search"));
      return;
    }
    let lastGroup = "";
    filtered.forEach((cmd, idx) => {
      if (cmd.group !== lastGroup) {
        lastGroup = cmd.group;
        list.appendChild(el("div", { cls: "palette-group", text: cmd.group }));
      }
      const row = el(
        "button",
        {
          cls: idx === selectedIdx ? "palette-item is-selected" : "palette-item",
          title: cmd.disabled ? ADMIN_REQUIRED_HINT : undefined,
          attrs: { type: "button", role: "option", "aria-selected": String(idx === selectedIdx), disabled: Boolean(cmd.disabled) },
          on: {
            click: () => execute(cmd),
            mouseenter: () => {
              selectedIdx = idx;
            },
          },
        },
        el(
          "span",
          { cls: "palette-item-left" },
          icon(cmd.iconName, "icon-sm muted"),
          el("span", { cls: "truncate", text: cmd.label }),
          cmd.hint ? el("span", { cls: "xsmall muted mono truncate", text: cmd.hint }) : null,
        ),
        cmd.shortcut ? el("kbd", { cls: "kbd", text: cmd.shortcut }) : null,
      );
      list.appendChild(row);
    });
  };

  input.addEventListener("input", () => {
    selectedIdx = 0;
    renderList();
  });

  const onKey = (ev: KeyboardEvent): void => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (filtered.length > 0) {
        selectedIdx = (selectedIdx + 1) % filtered.length;
        renderList();
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (filtered.length > 0) {
        selectedIdx = (selectedIdx - 1 + filtered.length) % filtered.length;
        renderList();
      }
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      const chosen = filtered[selectedIdx];
      if (chosen) execute(chosen);
    } else {
      trapFocus(dialog, ev);
    }
  };

  const dialog = el(
    "div",
    { cls: "modal-dialog palette-dialog", attrs: { role: "dialog", "aria-modal": "true", "aria-label": "Command palette" } },
    el("div", { cls: "palette-search" }, icon("search", "muted"), input, el("kbd", { cls: "kbd", text: "Esc" })),
    list,
    el(
      "div",
      { cls: "palette-foot" },
      el("span", { text: "Use arrow keys to navigate, Enter to run" }),
      el("span", { text: "Esc to close" }),
    ),
  );

  const backdrop = el(
    "div",
    {
      cls: "modal-backdrop palette-backdrop",
      on: {
        click: (ev) => {
          if (ev.target === backdrop) close();
        },
      },
    },
    dialog,
  );

  document.body.appendChild(backdrop);
  unregister = registerOverlay({
    kind: "palette",
    close,
    onKeyDown: onKey,
  });
  renderList();
  input.focus();
  return close;
}

/* ---------- Keyboard Shortcuts Overlay ---------- */

const SHORTCUTS: ReadonlyArray<readonly [string, string]> = [
  ["1 – 9", "Switch between the 9 views"],
  ["⌘K / Ctrl+K", "Open command palette"],
  ["/", "Focus process search"],
  ["P", "Pause or resume live stream"],
  ["R", "Refresh active view"],
  ["M", "Toggle privacy mask"],
  ["T", "Cycle color theme"],
  ["[", "Collapse or expand navigation rail"],
  ["?", "Show keyboard shortcuts"],
  ["Esc", "Close dialog, drawer, or palette"],
];

export function openShortcutsModal(): ModalHandle {
  const grid = el(
    "div",
    { cls: "shortcut-grid" },
    ...SHORTCUTS.map(([keys, desc]) =>
      el("div", { cls: "shortcut-row" }, el("span", { text: desc }), el("kbd", { cls: "kbd", text: keys })),
    ),
  );
  const handle = openModal({
    title: "Keyboard shortcuts",
    size: "md",
    body: [
      el("p", { cls: "small muted", text: "Single-key shortcuts are inactive while typing in a form field.", styles: { margin: "0" } }),
      grid,
    ],
  });
  handle.footer.appendChild(
    el("button", {
      cls: "btn btn-sm btn-primary",
      text: "Done",
      attrs: { type: "button" },
      on: { click: () => handle.close() },
    }),
  );
  return handle;
}
