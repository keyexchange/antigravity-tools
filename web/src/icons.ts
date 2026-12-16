// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Crisp 1.75px-stroke vector icons and animated brand mark built via createElementNS.

import { svgEl } from "./dom.js";
import type { HealthGrade } from "./types.js";

export type IconName =
  | "overview"
  | "ssd"
  | "antigravity"
  | "memory"
  | "cpu"
  | "processes"
  | "guardrails"
  | "alerts"
  | "storage"
  | "search"
  | "refresh"
  | "pause"
  | "play"
  | "eye"
  | "eyeOff"
  | "sun"
  | "moon"
  | "contrast"
  | "shield"
  | "lock"
  | "logout"
  | "check"
  | "warn"
  | "crit"
  | "info"
  | "close"
  | "copy"
  | "download"
  | "chevronLeft"
  | "chevronRight"
  | "chevronDown"
  | "menu"
  | "terminal"
  | "trash"
  | "undo"
  | "sliders"
  | "keyboard"
  | "external"
  | "bell"
  | "volume"
  | "focus"
  | "activity"
  | "folder"
  | "database"
  | "layers"
  | "zap";

type Primitive = readonly [string, Record<string, string | number>];

const ICON_DEFS: Record<IconName, readonly Primitive[]> = {
  overview: [
    ["rect", { x: 3, y: 3, width: 7, height: 9, rx: 1.5 }],
    ["rect", { x: 14, y: 3, width: 7, height: 5, rx: 1.5 }],
    ["rect", { x: 14, y: 12, width: 7, height: 9, rx: 1.5 }],
    ["rect", { x: 3, y: 16, width: 7, height: 5, rx: 1.5 }],
  ],
  ssd: [
    ["rect", { x: 3, y: 6, width: 18, height: 12, rx: 2 }],
    ["line", { x1: 7, y1: 12, x2: 11, y2: 12 }],
    ["circle", { cx: 16.5, cy: 12, r: 1.2 }],
  ],
  antigravity: [
    ["path", { d: "M12 3l8 3.5v5.5c0 5-3.4 8.5-8 10-4.6-1.5-8-5-8-10V6.5L12 3z" }],
    ["path", { d: "M8.8 14.5L12 8.5l3.2 6" }],
  ],
  memory: [
    ["rect", { x: 2.5, y: 7, width: 19, height: 10, rx: 1.5 }],
    ["rect", { x: 6, y: 10, width: 3, height: 4 }],
    ["rect", { x: 10.5, y: 10, width: 3, height: 4 }],
    ["rect", { x: 15, y: 10, width: 3, height: 4 }],
    ["line", { x1: 6, y1: 17, x2: 6, y2: 19.5 }],
    ["line", { x1: 12, y1: 17, x2: 12, y2: 19.5 }],
    ["line", { x1: 18, y1: 17, x2: 18, y2: 19.5 }],
  ],
  cpu: [
    ["rect", { x: 5, y: 5, width: 14, height: 14, rx: 2 }],
    ["rect", { x: 9, y: 9, width: 6, height: 6, rx: 1 }],
    ["path", { d: "M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3" }],
  ],
  processes: [
    ["path", { d: "M3 12h4l2.5-6 4 12 2.5-6H21" }],
  ],
  guardrails: [
    ["path", { d: "M12 3l7.5 3v5.5c0 4.8-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.7-7.5-9.5V6L12 3z" }],
    ["path", { d: "M9 12l2 2 4-4" }],
  ],
  alerts: [
    ["path", { d: "M6 9a6 6 0 0 1 12 0c0 5 2 6.5 2 6.5H4S6 14 6 9z" }],
    ["path", { d: "M10 19a2 2 0 0 0 4 0" }],
  ],
  storage: [
    ["ellipse", { cx: 12, cy: 6, rx: 7.5, ry: 3 }],
    ["path", { d: "M4.5 6v6c0 1.66 3.36 3 7.5 3s7.5-1.34 7.5-3V6" }],
    ["path", { d: "M4.5 12v6c0 1.66 3.36 3 7.5 3s7.5-1.34 7.5-3v-6" }],
  ],
  search: [
    ["circle", { cx: 11, cy: 11, r: 6.5 }],
    ["line", { x1: 16, y1: 16, x2: 20.5, y2: 20.5 }],
  ],
  refresh: [
    ["path", { d: "M20 11a8 8 0 1 0-2.3 5.6" }],
    ["path", { d: "M20 5v6h-6" }],
  ],
  pause: [
    ["rect", { x: 6.5, y: 5, width: 3.5, height: 14, rx: 1 }],
    ["rect", { x: 14, y: 5, width: 3.5, height: 14, rx: 1 }],
  ],
  play: [
    ["polygon", { points: "7,5 19,12 7,19" }],
  ],
  eye: [
    ["path", { d: "M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z" }],
    ["circle", { cx: 12, cy: 12, r: 3 }],
  ],
  eyeOff: [
    ["path", { d: "M3 3l18 18" }],
    ["path", { d: "M10.6 6.2A10.4 10.4 0 0 1 12 6c6.5 0 10 6 10 6a17.6 17.6 0 0 1-3.3 3.9" }],
    ["path", { d: "M6.5 8.2C3.8 10 2 12 2 12s3.5 6 10 6a9.8 9.8 0 0 0 4.3-1" }],
  ],
  sun: [
    ["circle", { cx: 12, cy: 12, r: 4 }],
    ["path", { d: "M12 2.5v2.5M12 19v2.5M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M2.5 12H5M19 12h2.5M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8" }],
  ],
  moon: [
    ["path", { d: "M19.5 14.5A7.5 7.5 0 0 1 9.5 4.5a7.5 7.5 0 1 0 10 10z" }],
  ],
  contrast: [
    ["circle", { cx: 12, cy: 12, r: 8.5 }],
    ["path", { d: "M12 3.5a8.5 8.5 0 0 1 0 17z", fill: "currentColor" }],
  ],
  shield: [
    ["path", { d: "M12 3l7.5 3v5.5c0 4.8-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.7-7.5-9.5V6L12 3z" }],
  ],
  lock: [
    ["rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }],
    ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }],
  ],
  logout: [
    ["path", { d: "M9 20H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h4" }],
    ["path", { d: "M16 16l4-4-4-4" }],
    ["line", { x1: 20, y1: 12, x2: 9, y2: 12 }],
  ],
  check: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["path", { d: "M8.5 12.2l2.3 2.3 4.8-5" }],
  ],
  warn: [
    ["path", { d: "M12 3.5L2.5 19.5h19L12 3.5z" }],
    ["line", { x1: 12, y1: 10, x2: 12, y2: 14 }],
    ["circle", { cx: 12, cy: 16.8, r: 0.7, fill: "currentColor" }],
  ],
  crit: [
    ["polygon", { points: "7.8,3 16.2,3 21,7.8 21,16.2 16.2,21 7.8,21 3,16.2 3,7.8" }],
    ["line", { x1: 12, y1: 8, x2: 12, y2: 13 }],
    ["circle", { cx: 12, cy: 16.2, r: 0.7, fill: "currentColor" }],
  ],
  info: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["line", { x1: 12, y1: 11, x2: 12, y2: 16 }],
    ["circle", { cx: 12, cy: 8, r: 0.7, fill: "currentColor" }],
  ],
  close: [
    ["path", { d: "M6 6l12 12M18 6L6 18" }],
  ],
  copy: [
    ["rect", { x: 9, y: 9, width: 11, height: 11, rx: 1.5 }],
    ["path", { d: "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1" }],
  ],
  download: [
    ["path", { d: "M12 4v11M7.5 10.5L12 15l4.5-4.5" }],
    ["path", { d: "M4 19h16" }],
  ],
  chevronLeft: [["path", { d: "M15 6l-6 6 6 6" }]],
  chevronRight: [["path", { d: "M9 6l6 6-6 6" }]],
  chevronDown: [["path", { d: "M6 9l6 6 6-6" }]],
  menu: [["path", { d: "M4 6h16M4 12h16M4 18h16" }]],
  terminal: [
    ["rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }],
    ["path", { d: "M7 9l3 3-3 3M12.5 15H17" }],
  ],
  trash: [
    ["path", { d: "M4 7h16M9 7V4.5h6V7M6.5 7l1 12.5h9l1-12.5" }],
  ],
  undo: [
    ["path", { d: "M9 14L4 9l5-5" }],
    ["path", { d: "M4 9h10.5a5.5 5.5 0 0 1 0 11H11" }],
  ],
  sliders: [
    ["path", { d: "M4 7h10M18 7h2M4 17h4M12 17h8" }],
    ["circle", { cx: 16, cy: 7, r: 2 }],
    ["circle", { cx: 10, cy: 17, r: 2 }],
  ],
  keyboard: [
    ["rect", { x: 2.5, y: 6, width: 19, height: 12, rx: 2 }],
    ["path", { d: "M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10" }],
  ],
  external: [
    ["path", { d: "M14 4h6v6M10 14L20 4" }],
    ["path", { d: "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" }],
  ],
  bell: [
    ["path", { d: "M6 9a6 6 0 0 1 12 0c0 5 2 6.5 2 6.5H4S6 14 6 9z" }],
    ["path", { d: "M10 19a2 2 0 0 0 4 0" }],
  ],
  volume: [
    ["polygon", { points: "11,5 6,9 3,9 3,15 6,15 11,19" }],
    ["path", { d: "M15.5 8.5a5 5 0 0 1 0 7M18.5 6a8.5 8.5 0 0 1 0 12" }],
  ],
  focus: [
    ["circle", { cx: 12, cy: 12, r: 3 }],
    ["path", { d: "M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3" }],
  ],
  activity: [["path", { d: "M3 12h4l3-7 4 14 3-7h4" }]],
  folder: [
    ["path", { d: "M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2.5h8.5A1.5 1.5 0 0 1 21 9v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18V6.5z" }],
  ],
  database: [
    ["ellipse", { cx: 12, cy: 6, rx: 7.5, ry: 3 }],
    ["path", { d: "M4.5 6v12c0 1.66 3.36 3 7.5 3s7.5-1.34 7.5-3V6" }],
    ["path", { d: "M4.5 12c0 1.66 3.36 3 7.5 3s7.5-1.34 7.5-3" }],
  ],
  layers: [
    ["polygon", { points: "12,3 21,8 12,13 3,8" }],
    ["path", { d: "M3 12.5l9 5 9-5M3 16.5l9 5 9-5" }],
  ],
  zap: [["polygon", { points: "13,2.5 4.5,13.5 11.5,13.5 10.5,21.5 19.5,10.5 12.5,10.5" }]],
};

export function icon(name: IconName, extraCls = ""): SVGElement {
  const defs = ICON_DEFS[name];
  const cls = extraCls ? `icon ${extraCls}` : "icon";
  const svg = svgEl("svg", {
    class: cls,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.75",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
    focusable: "false",
  });
  for (const [tag, attrs] of defs) {
    svg.appendChild(svgEl(tag, attrs));
  }
  return svg;
}

export function createBrandMark(grade: HealthGrade | "neutral" = "healthy", sizePx = 30): SVGElement {
  const svg = svgEl(
    "svg",
    {
      class: "brand-mark",
      width: sizePx,
      height: sizePx,
      viewBox: "0 0 32 32",
      fill: "none",
      "data-grade": grade,
      "aria-hidden": "true",
      focusable: "false",
    },
    svgEl("rect", {
      x: 1,
      y: 1,
      width: 30,
      height: 30,
      rx: 8,
      stroke: "currentColor",
      "stroke-opacity": "0.3",
      "stroke-width": "1.2",
    }),
    svgEl("path", {
      d: "M16 4.5 L25.5 8.5 V15.8 C25.5 21.8 21.4 25.9 16 27.8 C10.6 25.9 6.5 21.8 6.5 15.8 V8.5 Z",
      stroke: "currentColor",
      "stroke-width": "1.7",
      "stroke-linejoin": "round",
    }),
    svgEl("circle", {
      class: "brand-ring",
      cx: 16,
      cy: 16,
      r: 5.8,
      "stroke-width": "1.5",
      "stroke-dasharray": "25 11",
      "stroke-linecap": "round",
    }),
    svgEl("path", {
      d: "M13.2 18.2 L16 12.6 L18.8 18.2",
      stroke: "currentColor",
      "stroke-width": "1.6",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    }),
    svgEl("circle", {
      class: "brand-core",
      cx: 16,
      cy: 20,
      r: 1.35,
    }),
  );
  return svg;
}
