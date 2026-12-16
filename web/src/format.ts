// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Deterministic number, byte, duration, timestamp, and privacy-mask formatters.

const BIN_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"] as const;
const DEC_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"] as const;

export const EMPTY_DASH = "—";

export function isFiniteNum(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isFinite(raw);
}

export function fmtBytes(raw: number | null | undefined, digits = 1): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  const sign = raw < 0 ? "-" : "";
  let mag = Math.abs(raw);
  let idx = 0;
  while (mag >= 1024 && idx < BIN_UNITS.length - 1) {
    mag /= 1024;
    idx += 1;
  }
  const fixed = idx === 0 ? Math.round(mag).toString() : mag.toFixed(mag >= 100 ? 0 : digits);
  return `${sign}${fixed} ${BIN_UNITS[idx]}`;
}

export function fmtBytesDecimal(raw: number | null | undefined, digits = 1): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  const sign = raw < 0 ? "-" : "";
  let mag = Math.abs(raw);
  let idx = 0;
  while (mag >= 1000 && idx < DEC_UNITS.length - 1) {
    mag /= 1000;
    idx += 1;
  }
  const fixed = idx === 0 ? Math.round(mag).toString() : mag.toFixed(mag >= 100 ? 0 : digits);
  return `${sign}${fixed} ${DEC_UNITS[idx]}`;
}

export function fmtBps(raw: number | null | undefined): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  return `${fmtBytes(raw, 1)}/s`;
}

export function fmtPct(raw: number | null | undefined, digits = 1): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  return `${raw.toFixed(digits)}%`;
}

export function fmtNum(raw: number | string | null | undefined, digits = 0): string {
  if (raw === null || raw === undefined || raw === "") return EMPTY_DASH;
  if (typeof raw === "string") {
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || raw.length > 15) return raw;
    return parsed.toLocaleString("en-US", {
      minimumFractionDigits: digits,
      maximumFractionDigits: digits,
    });
  }
  if (!Number.isFinite(raw)) return EMPTY_DASH;
  return raw.toLocaleString("en-US", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

export function fmtRatio(raw: number | null | undefined, suffix = "x"): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  const digits = raw >= 100 ? 0 : raw >= 10 ? 1 : 2;
  return `${raw.toFixed(digits)}${suffix}`;
}

export function fmtTemp(raw: number | null | undefined): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  return `${raw.toFixed(1)} °C`;
}

export function fmtWatts(raw: number | null | undefined): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  return `${raw.toFixed(1)} W`;
}

export function fmtSigned(raw: number | null | undefined, digits = 1, unit = ""): string {
  if (!isFiniteNum(raw)) return EMPTY_DASH;
  const prefix = raw > 0 ? "+" : "";
  return `${prefix}${raw.toFixed(digits)}${unit}`;
}

export function fmtDurationSec(raw: number | null | undefined): string {
  if (!isFiniteNum(raw) || raw < 0) return EMPTY_DASH;
  const secs = Math.floor(raw);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ${secs % 60}s`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h`;
}

export function fmtDays(raw: number | null | undefined): string {
  if (!isFiniteNum(raw) || raw < 0) return EMPTY_DASH;
  if (raw >= 36500) return "> 100 yr";
  if (raw >= 365) return `${(raw / 365.25).toFixed(1)} yr`;
  if (raw >= 30) return `${Math.round(raw)} d`;
  return `${raw.toFixed(1)} d`;
}

export function fmtTime(tsMs: number | null | undefined): string {
  if (!isFiniteNum(tsMs) || tsMs <= 0) return EMPTY_DASH;
  const d = new Date(tsMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function fmtDateTime(tsMs: number | null | undefined): string {
  if (!isFiniteNum(tsMs) || tsMs <= 0) return EMPTY_DASH;
  const d = new Date(tsMs);
  const yyyy = d.getFullYear();
  const mo = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mo}-${dd} ${fmtTime(tsMs)}`;
}

export function fmtAxisTime(tsMs: number, spanMs: number): string {
  const d = new Date(tsMs);
  if (spanMs >= 86_400_000 * 2) {
    const mo = String(d.getMonth() + 1).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    return `${mo}-${dd}`;
  }
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  if (spanMs <= 900_000) {
    const ss = String(d.getSeconds()).padStart(2, "0");
    return `${hh}:${mm}:${ss}`;
  }
  return `${hh}:${mm}`;
}

export function fmtRelative(tsMs: number | null | undefined, nowMs = Date.now()): string {
  if (!isFiniteNum(tsMs) || tsMs <= 0) return EMPTY_DASH;
  const diffSec = Math.round((nowMs - tsMs) / 1000);
  if (diffSec < 5) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function fmtHash(hex: string | null | undefined, keep = 12): string {
  if (!hex) return EMPTY_DASH;
  if (hex.length <= keep + 4) return hex;
  return `${hex.slice(0, keep)}...${hex.slice(-4)}`;
}

export function fmtJson(raw: string | Record<string, unknown> | null | undefined): string {
  if (raw === null || raw === undefined) return "{}";
  if (typeof raw === "string") {
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  }
  return JSON.stringify(raw, null, 2);
}

export function clamp(val: number, lo: number, hi: number): number {
  if (!Number.isFinite(val)) return lo;
  return Math.min(hi, Math.max(lo, val));
}

export function maskPath(raw: string | null | undefined, masked: boolean): string {
  if (!raw) return EMPTY_DASH;
  if (!masked) return raw;
  return raw
    .replace(/\/Users\/[^/\s"'`]+/g, "~")
    .replace(/\/home\/[^/\s"'`]+/g, "~")
    .replace(/[A-Za-z]:\\Users\\[^\\\s"'`]+/g, "~");
}

export function maskHost(raw: string | null | undefined, masked: boolean): string {
  if (!raw) return EMPTY_DASH;
  return masked ? "host-hidden" : raw;
}

export function maskUser(raw: string | null | undefined, masked: boolean): string {
  if (!raw) return EMPTY_DASH;
  return masked ? "user-hidden" : raw;
}

export function maskSerial(raw: string | null | undefined, masked: boolean): string {
  if (!raw) return EMPTY_DASH;
  return masked ? "••••••••" : raw;
}

export const PRIVACY_EDIT_HINT = "Turn off Privacy Mask to edit paths";

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function maskOrigin(origin: string, masked: boolean): string {
  if (!masked) return origin;
  try {
    const parsed = new URL(origin);
    const portPart = parsed.port ? `:${parsed.port}` : "";
    return `${parsed.protocol}//host-hidden${portPart}`;
  } catch {
    return "http://host-hidden";
  }
}

export function maskText(
  raw: string | null | undefined,
  masked: boolean,
  hostname?: string,
  username?: string,
): string {
  if (!raw) return EMPTY_DASH;
  if (!masked) return raw;
  let out = maskPath(raw, true);
  if (hostname && hostname.length >= 2) {
    out = out.replace(new RegExp(escapeRegExp(hostname), "gi"), "host-hidden");
  }
  if (username && username.length >= 2) {
    out = out.replaceAll(username, "user-hidden");
  }
  return out;
}

export function categoryLabel(cat: string): string {
  switch (cat) {
    case "antigravity":
      return "Antigravity";
    case "agent_mcp":
      return "Agent & MCP";
    case "vm_container":
      return "VMs & Containers";
    case "browser":
      return "Browsers";
    case "companion":
      return "Companion";
    case "build_index":
      return "Build & Index";
    case "system":
      return "System";
    case "other":
      return "Other";
    default:
      return cat || "Other";
  }
}

export function editionLabel(edition: string | null | undefined): string {
  if (edition === "rust") return "Rust";
  if (edition === "python") return "Python";
  return "Local";
}

export function gradeLabel(grade: string): string {
  switch (grade) {
    case "healthy":
      return "Healthy";
    case "watch":
      return "Watch";
    case "degraded":
      return "Degraded";
    case "critical":
      return "Critical";
    default:
      return "Unknown";
  }
}

const ACRONYMS: Readonly<Record<string, string>> = {
  cpu: "CPU",
  ssd: "SSD",
  ram: "RAM",
  nvme: "NVMe",
  wal: "WAL",
  fd: "FD",
  fds: "FDs",
  io: "I/O",
  db: "DB",
  sqlite: "SQLite",
  tbw: "TBW",
  mcp: "MCP",
  vm: "VM",
  pid: "PID",
  api: "API",
};

export function titleCase(raw: string): string {
  if (!raw) return EMPTY_DASH;
  return raw
    .replaceAll("_", " ")
    .split(/\s+/)
    .map((word) => {
      const lower = word.toLowerCase();
      if (ACRONYMS[lower]) return ACRONYMS[lower];
      return word.charAt(0).toUpperCase() + word.slice(1);
    })
    .join(" ");
}

export function plural(n: number, singular: string, pluralForm = `${singular}s`): string {
  return `${n} ${n === 1 ? singular : pluralForm}`;
}

export function themeLabel(theme: string): string {
  switch (theme) {
    case "obsidian":
      return "Obsidian";
    case "alabaster":
      return "Alabaster";
    case "contrast":
      return "High Contrast";
    case "system":
      return "System";
    default:
      return titleCase(theme);
  }
}

export function smartSourceLabel(kind: string | null | undefined): string {
  switch ((kind ?? "").toLowerCase()) {
    case "iokit_nvme_smart":
    case "iokit":
      return "IOKit NVMe SMART";
    case "linux_nvme":
    case "linux_nvme_ioctl":
    case "nvme_sysfs":
      return "Linux NVMe";
    case "smartctl":
      return "smartctl";
    case "":
    case "none":
    case "unavailable":
      return "Unavailable";
    default:
      return titleCase(kind as string);
  }
}
