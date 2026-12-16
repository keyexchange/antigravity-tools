// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Browser entrypoint for Antigravity Guard v1.2.0.
import { AgyGuardApp } from "./app.js";
export function startApp(targetId = "app") {
    if (typeof document === "undefined")
        return null;
    const root = document.getElementById(targetId);
    if (!root)
        return null;
    const app = new AgyGuardApp(root);
    void app.boot();
    return app;
}
startApp();
