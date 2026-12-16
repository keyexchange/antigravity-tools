// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Runtime semantic polarity and tone assignment (no static color classes).

import type { BindColor, HealthGrade, Tone } from "./types.js";

export function toneLowerIsBetter(
  metricVal: number | null | undefined,
  warnAt: number,
  critAt: number,
): Tone {
  if (typeof metricVal !== "number" || !Number.isFinite(metricVal)) return "neutral";
  if (metricVal >= critAt) return "crit";
  if (metricVal >= warnAt) return "warn";
  return "good";
}

export function toneHigherIsBetter(
  metricVal: number | null | undefined,
  warnBelow: number,
  critBelow: number,
): Tone {
  if (typeof metricVal !== "number" || !Number.isFinite(metricVal)) return "neutral";
  if (metricVal < critBelow) return "crit";
  if (metricVal < warnBelow) return "warn";
  return "good";
}

export function toneDelta(deltaVal: number | null | undefined, lowerIsBetter = false): Tone {
  if (typeof deltaVal !== "number" || !Number.isFinite(deltaVal) || deltaVal === 0) {
    return "neutral";
  }
  const positive = deltaVal > 0;
  if (lowerIsBetter) return positive ? "warn" : "good";
  return positive ? "good" : "crit";
}

export function toneForGrade(grade: HealthGrade | string | null | undefined): Tone {
  switch (grade) {
    case "healthy":
      return "good";
    case "watch":
    case "degraded":
      return "warn";
    case "critical":
      return "crit";
    default:
      return "neutral";
  }
}

export function toneForSeverity(sev: string | null | undefined): Tone {
  switch ((sev ?? "").toLowerCase()) {
    case "critical":
    case "crit":
    case "high":
    case "failed":
    case "denied":
    case "vulnerable":
    case "vulnerable_live":
    case "truncation_detected":
    case "serious":
      return "crit";
    case "warning":
    case "warn":
    case "watch":
    case "medium":
    case "moderate":
    case "fair":
    case "stale_binary":
    case "check_daemon":
    case "high_amplification":
    case "degraded":
    case "elevated":
      return "warn";
    case "ok":
    case "good":
    case "low":
    case "clean":
    case "patched":
    case "healthy":
    case "nominal":
    case "normal":
    case "verified":
    case "resolved":
    case "restored":
      return "good";
    case "info":
    case "dry_run":
    case "acknowledged":
    case "idle":
      return "info";
    default:
      return "neutral";
  }
}

export function toneForPressure(level: number | null | undefined): Tone {
  if (typeof level !== "number" || !Number.isFinite(level)) return "neutral";
  if (level >= 4) return "crit";
  if (level >= 2) return "warn";
  return "good";
}

export function applyTone(node: Element, tone: Tone): void {
  node.setAttribute("data-tone", tone);
}

export function applyMetricBinding(
  node: Element,
  bindKey: string,
  bindColor: BindColor,
  tone: Tone,
): void {
  node.setAttribute("data-bind", bindKey);
  node.setAttribute("data-bind-color", bindColor);
  node.setAttribute("data-tone", tone);
}
