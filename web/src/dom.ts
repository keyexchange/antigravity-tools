// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Strict-CSP DOM and SVG element builders using safe text and CSSOM APIs only.

const SVG_NS = "http://www.w3.org/2000/svg";

export type Child = Node | string | null | undefined | false;

export interface ElementOptions<K extends keyof HTMLElementTagNameMap> {
  cls?: string;
  text?: string;
  title?: string;
  id?: string;
  attrs?: Record<string, string | number | boolean | null | undefined>;
  data?: Record<string, string | number | boolean | null | undefined>;
  styles?: Record<string, string>;
  on?: {
    [E in keyof HTMLElementEventMap]?: (
      ev: HTMLElementEventMap[E],
      target: HTMLElementTagNameMap[K],
    ) => void;
  };
}

export function setStyles(node: HTMLElement, styles: Record<string, string>): void {
  for (const [prop, val] of Object.entries(styles)) {
    node.style.setProperty(prop, val);
  }
}

export function appendChildren(parent: Node, children: readonly Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === "string") {
      parent.appendChild(document.createTextNode(child));
    } else {
      parent.appendChild(child);
    }
  }
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  opts?: ElementOptions<K>,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (opts) {
    if (opts.cls) node.className = opts.cls;
    if (opts.id) node.id = opts.id;
    if (opts.title !== undefined) node.title = opts.title;
    if (opts.text !== undefined) node.textContent = opts.text;
    if (opts.attrs) {
      for (const [key, raw] of Object.entries(opts.attrs)) {
        if (raw === null || raw === undefined || raw === false) continue;
        const lower = key.toLowerCase();
        if (lower === "style" || lower.startsWith("on")) continue;
        if (raw === true) {
          node.setAttribute(key, "");
        } else {
          node.setAttribute(key, String(raw));
        }
      }
    }
    if (opts.data) {
      for (const [key, raw] of Object.entries(opts.data)) {
        if (raw === null || raw === undefined) continue;
        node.setAttribute(`data-${key}`, String(raw));
      }
    }
    if (opts.styles) {
      setStyles(node, opts.styles);
    }
    if (opts.on) {
      for (const [eventName, handler] of Object.entries(opts.on)) {
        if (!handler) continue;
        const fn = handler as (ev: Event, target: HTMLElementTagNameMap[K]) => void;
        node.addEventListener(eventName, (ev: Event) => fn(ev, node));
      }
    }
  }
  appendChildren(node, children);
  return node;
}

export function svgEl(
  tag: string,
  attrs?: Record<string, string | number>,
  ...children: SVGElement[]
): SVGElement {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [key, raw] of Object.entries(attrs)) {
      const lower = key.toLowerCase();
      if (lower === "style" || lower.startsWith("on")) continue;
      node.setAttribute(key, String(raw));
    }
  }
  for (const child of children) {
    node.appendChild(child);
  }
  return node;
}

export function clear(node: Element): void {
  node.replaceChildren();
}

export function setText(node: Node, text: string): void {
  if (node.textContent !== text) {
    node.textContent = text;
  }
}

export function safeHref(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const candidate = target as { tagName?: string; isContentEditable?: boolean };
  if (candidate.isContentEditable) return true;
  const tag = (candidate.tagName ?? "").toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

export function downloadText(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const link = el("a", {
    attrs: { href: objectUrl, download: filename },
    cls: "sr-only",
  });
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

export function csvCell(raw: unknown): string {
  const str = raw === null || raw === undefined ? "" : String(raw);
  // Prefix formula-like leading characters to prevent spreadsheet formula injection,
  // while keeping plain finite negative numbers unquoted to match backend exports.
  const isNegativeNum = /^-\d+(?:\.\d+)?$/.test(str);
  const guarded = !isNegativeNum && /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(guarded)) {
    return `"${guarded.replaceAll('"', '""')}"`;
  }
  return guarded;
}

export function toCsv(headers: readonly string[], records: ReadonlyArray<readonly unknown[]>): string {
  const lines = [headers.map(csvCell).join(",")];
  for (const rec of records) {
    lines.push(rec.map(csvCell).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}
