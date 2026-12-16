// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Sign-in screen: exchanges an access token for an HttpOnly session cookie via CSRF.
// Never stores tokens in localStorage or sessionStorage.

import { ApiError, type ApiClient } from "./api.js";
import { clear, el } from "./dom.js";
import { editionLabel, themeLabel } from "./format.js";
import { createBrandMark, icon } from "./icons.js";
import { APP_VERSION, type AuthStatus, type HealthzResponse, type LoginResponse, type ThemeChoice } from "./types.js";
import { notice, pill } from "./ui.js";

export interface AuthViewOptions {
  api: ApiClient;
  auth: AuthStatus | null;
  healthz: HealthzResponse | null;
  theme: ThemeChoice;
  initialMessage?: string | null;
  onCycleTheme: () => void;
  onAuthenticated: (res: LoginResponse) => void | Promise<void>;
}

export function renderAuthView(root: HTMLElement, opts: AuthViewOptions): void {
  clear(root);
  let revealed = false;

  const errorSlot = el("div");
  if (opts.initialMessage) {
    errorSlot.appendChild(notice("warn", "Session ended", opts.initialMessage));
  }

  const tokenInput = el("input", {
    cls: "input",
    id: "agy-token-input",
    attrs: {
      type: "password",
      name: "token",
      placeholder: "Paste admin or viewer access token",
      autocomplete: "current-password",
      required: true,
      maxlength: 512,
      spellcheck: "false",
    },
  });

  const eyeBtn = el(
    "button",
    {
      cls: "auth-eye-btn",
      attrs: { type: "button", "aria-label": "Show token", "aria-pressed": "false" },
      on: {
        click: () => {
          revealed = !revealed;
          tokenInput.setAttribute("type", revealed ? "text" : "password");
          eyeBtn.setAttribute("aria-label", revealed ? "Hide token" : "Show token");
          eyeBtn.setAttribute("aria-pressed", String(revealed));
          eyeBtn.replaceChildren(icon(revealed ? "eyeOff" : "eye", "icon-sm"));
        },
      },
    },
    icon("eye", "icon-sm"),
  );

  const submitBtn = el(
    "button",
    {
      cls: "btn btn-primary btn-block",
      attrs: { type: "submit" },
    },
    icon("lock", "icon-sm"),
    "Sign in",
  );

  const showError = (title: string, detail: string): void => {
    clear(errorSlot);
    errorSlot.appendChild(notice("crit", title, detail));
  };

  const form = el(
    "form",
    {
      cls: "auth-form",
      attrs: { method: "post", novalidate: true },
      on: {
        submit: async (ev) => {
          ev.preventDefault();
          const token = tokenInput.value.trim();
          if (!token) {
            showError("Access token required", "Enter the admin or viewer token from the server startup output or token file.");
            tokenInput.focus();
            return;
          }
          clear(errorSlot);
          submitBtn.disabled = true;
          submitBtn.textContent = "Verifying...";
          try {
            const res = await opts.api.login(token);
            tokenInput.value = "";
            await opts.onAuthenticated(res);
          } catch (err) {
            tokenInput.value = "";
            submitBtn.disabled = false;
            submitBtn.replaceChildren(icon("lock", "icon-sm"), document.createTextNode("Sign in"));
            if (err instanceof ApiError) {
              if (err.status === 401) {
                showError("Invalid access token", "The token did not match the configured admin or viewer token.");
              } else if (err.status === 429) {
                const hint = err.retryAfterSec
                  ? `Too many sign-in attempts. Wait ${err.retryAfterSec} seconds before trying again.`
                  : "Too many sign-in attempts. Wait a moment before trying again.";
                showError("Rate limit reached", hint);
              } else if (err.status === 403) {
                showError("Request rejected", err.message || "CSRF or origin verification failed. Reload and try again.");
              } else {
                showError("Sign-in failed", err.message);
              }
            } else {
              showError("Connection error", "Could not reach the local Antigravity Guard server.");
            }
          }
        },
      },
    },
    errorSlot,
    el(
      "div",
      { cls: "field" },
      el("label", { cls: "field-label", text: "Access token", attrs: { for: "agy-token-input" } }),
      el("div", { cls: "auth-input-wrap" }, tokenInput, eyeBtn),
      el("span", {
        cls: "field-hint",
        text: "Stored only as an HttpOnly session cookie. Never saved in browser storage.",
      }),
    ),
    submitBtn,
  );

  const ed = opts.healthz ? `${editionLabel(opts.healthz.edition)} v${opts.healthz.version}` : `v${APP_VERSION}`;
  const tlsOn = Boolean(opts.auth?.tls_enabled);

  const themeName = themeLabel(opts.theme);
  const themeBtn = el(
    "button",
    {
      cls: "btn btn-sm",
      title: "Switch theme",
      attrs: { type: "button", "aria-label": `Switch theme (current: ${themeName})` },
      on: { click: opts.onCycleTheme },
    },
    icon(opts.theme === "alabaster" ? "sun" : opts.theme === "contrast" ? "contrast" : "moon", "icon-sm"),
    themeName,
  );

  const shell = el(
    "div",
    { cls: "auth-shell" },
    el("div", { cls: "auth-theme-row" }, themeBtn),
    el(
      "main",
      { cls: "auth-card", id: "main-content" },
      el(
        "div",
        { cls: "auth-head" },
        createBrandMark("healthy", 40),
        el(
          "div",
          undefined,
          el("h1", { cls: "auth-title", text: "Antigravity Guard" }),
          el("p", { cls: "auth-subtitle", text: "Local host health and SSD endurance monitor" }),
        ),
      ),
      el("p", {
        cls: "auth-hint",
        text: "Enter your admin token for full controls, or a viewer token for read-only telemetry. Set AGY_GUARD_TOKEN or pass --token-file when launching the server.",
      }),
      form,
      el(
        "div",
        { cls: "auth-meta" },
        el(
          "div",
          { cls: "row-wrap" },
          pill(tlsOn ? "TLS active" : "Loopback HTTP", tlsOn ? "good" : "info", { small: true }),
          pill("CSRF protected", "neutral", { small: true }),
        ),
        el("span", { cls: "mono xsmall", text: ed }),
      ),
    ),
  );

  root.appendChild(shell);
  tokenInput.focus();
}
