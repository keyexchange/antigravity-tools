// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Non-sensitive UI preferences (never stores auth tokens or CSRF secrets).

import {
  TIME_RANGES,
  type Density,
  type ResolvedTheme,
  type ThemeChoice,
  type TimeRange,
  type UiPrefs,
} from "./types.js";

export const PREFS_STORAGE_KEY = "agy_guard_prefs";

const VALID_THEMES: readonly ThemeChoice[] = ["obsidian", "alabaster", "contrast", "system"];
const VALID_DENSITIES: readonly Density[] = ["comfortable", "compact"];
const THEME_CYCLE: readonly ThemeChoice[] = ["obsidian", "alabaster", "contrast", "system"];

export function defaultPrefs(): UiPrefs {
  return {
    theme: "obsidian",
    density: "comfortable",
    privacyMask: false,
    railCollapsed: false,
    notifications: false,
    alertChime: false,
    timeRange: "1h",
  };
}

export function loadPrefs(): UiPrefs {
  const base = defaultPrefs();
  try {
    const raw = globalThis.localStorage?.getItem(PREFS_STORAGE_KEY);
    if (!raw) return base;
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return base;
    if (VALID_THEMES.includes(parsed.theme as ThemeChoice)) {
      base.theme = parsed.theme as ThemeChoice;
    }
    if (VALID_DENSITIES.includes(parsed.density as Density)) {
      base.density = parsed.density as Density;
    }
    if (typeof parsed.privacyMask === "boolean") base.privacyMask = parsed.privacyMask;
    if (typeof parsed.railCollapsed === "boolean") base.railCollapsed = parsed.railCollapsed;
    if (typeof parsed.notifications === "boolean") base.notifications = parsed.notifications;
    if (typeof parsed.alertChime === "boolean") base.alertChime = parsed.alertChime;
    if (TIME_RANGES.includes(parsed.timeRange as TimeRange)) {
      base.timeRange = parsed.timeRange as TimeRange;
    }
  } catch {
    return base;
  }
  return base;
}

export function savePrefs(prefs: UiPrefs): void {
  // Strictly allow-list non-sensitive UI preference fields.
  const sanitized: UiPrefs = {
    theme: VALID_THEMES.includes(prefs.theme) ? prefs.theme : "obsidian",
    density: VALID_DENSITIES.includes(prefs.density) ? prefs.density : "comfortable",
    privacyMask: Boolean(prefs.privacyMask),
    railCollapsed: Boolean(prefs.railCollapsed),
    notifications: Boolean(prefs.notifications),
    alertChime: Boolean(prefs.alertChime),
    timeRange: TIME_RANGES.includes(prefs.timeRange) ? prefs.timeRange : "1h",
  };
  try {
    globalThis.localStorage?.setItem(PREFS_STORAGE_KEY, JSON.stringify(sanitized));
  } catch {
    // Ignore storage quota or restricted-context errors.
  }
}

export function resolveTheme(choice: ThemeChoice): ResolvedTheme {
  if (choice !== "system") return choice;
  try {
    if (globalThis.matchMedia?.("(prefers-color-scheme: light)").matches) {
      return "alabaster";
    }
  } catch {
    return "obsidian";
  }
  return "obsidian";
}

export function applyPrefsToDocument(prefs: UiPrefs): ResolvedTheme {
  const resolved = resolveTheme(prefs.theme);
  document.documentElement.setAttribute("data-theme", resolved);
  document.documentElement.setAttribute("data-density", prefs.density);
  return resolved;
}

export function nextTheme(current: ThemeChoice): ThemeChoice {
  const idx = THEME_CYCLE.indexOf(current);
  return THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
}

export function prefersReducedMotion(): boolean {
  try {
    return Boolean(globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
  } catch {
    return false;
  }
}

export function playAlertChime(isCritical: boolean): boolean {
  try {
    const Ctor =
      globalThis.AudioContext ??
      (globalThis as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!Ctor) return false;
    const ctx = new Ctor();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    const now = ctx.currentTime;
    const baseHz = isCritical ? 660 : 523.25;
    const endHz = isCritical ? 880 : 659.25;
    osc.type = "sine";
    osc.frequency.setValueAtTime(baseHz, now);
    osc.frequency.exponentialRampToValueAtTime(endHz, now + 0.12);
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.exponentialRampToValueAtTime(0.045, now + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.28);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.3);
    setTimeout(() => {
      void ctx.close?.();
    }, 450);
    return true;
  } catch {
    return false;
  }
}

export async function requestNotificationPermission(): Promise<boolean> {
  if (typeof Notification === "undefined") return false;
  if (Notification.permission === "granted") return true;
  if (Notification.permission === "denied") return false;
  try {
    const res = await Notification.requestPermission();
    return res === "granted";
  } catch {
    return false;
  }
}

export function sendDesktopNotification(title: string, body: string): boolean {
  if (typeof Notification === "undefined" || Notification.permission !== "granted") {
    return false;
  }
  try {
    new Notification(title, { body, icon: "/favicon.svg", silent: true });
    return true;
  } catch {
    return false;
  }
}
