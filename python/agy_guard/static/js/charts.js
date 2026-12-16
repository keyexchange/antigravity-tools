// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// DPR-scaled HTML5 Canvas chart engine with strict zero-dimension guards,
// monotone cubic interpolation, interactive crosshair, drag-zoom, and rAF easing.
// Radial ticks and indicator dots use canvas translate/rotate transforms.
import { clear, el, setStyles } from "./dom.js";
import { clamp, fmtAxisTime } from "./format.js";
import { prefersReducedMotion } from "./prefs.js";
function readVar(style, name, fallback) {
    const got = style?.getPropertyValue(name)?.trim();
    return got ? got : fallback;
}
export function getChartPalette() {
    let style = null;
    try {
        if (typeof getComputedStyle === "function" && document.documentElement) {
            style = getComputedStyle(document.documentElement);
        }
    }
    catch {
        style = null;
    }
    const s1 = readVar(style, "--chart-s1", "#38bdf8");
    const s2 = readVar(style, "--chart-s2", "#2dd4bf");
    const s3 = readVar(style, "--chart-s3", "#f59e0b");
    const s4 = readVar(style, "--chart-s4", "#f43f5e");
    const s5 = readVar(style, "--chart-s5", "#818cf8");
    const s6 = readVar(style, "--chart-s6", "#a3e635");
    const s7 = readVar(style, "--chart-s7", "#fb923c");
    const s8 = readVar(style, "--chart-s8", "#94a3b8");
    return {
        ink: readVar(style, "--ink", "#f1f5f9"),
        muted: readVar(style, "--ink-muted", "#94a3b8"),
        axis: readVar(style, "--chart-axis", "#64748b"),
        grid: readVar(style, "--chart-grid", "rgba(148, 163, 184, 0.09)"),
        track: readVar(style, "--chart-track", "rgba(148, 163, 184, 0.12)"),
        idle: readVar(style, "--chart-idle", "rgba(148, 163, 184, 0.14)"),
        surface: readVar(style, "--bg-surface", "#0e1218"),
        accent: readVar(style, "--accent", "#38bdf8"),
        accent2: readVar(style, "--accent-2", "#2dd4bf"),
        good: readVar(style, "--tone-good", "#10b981"),
        warn: readVar(style, "--tone-warn", "#f59e0b"),
        crit: readVar(style, "--tone-crit", "#f43f5e"),
        info: readVar(style, "--tone-info", "#38bdf8"),
        neutral: readVar(style, "--tone-neutral", "#94a3b8"),
        series: [s1, s2, s3, s4, s5, s6, s7, s8],
        fontSans: readVar(style, "--font-sans", "system-ui, sans-serif"),
        fontMono: readVar(style, "--font-mono", "ui-monospace, monospace"),
    };
}
export function toneColor(pal, tone) {
    switch (tone) {
        case "good":
            return pal.good;
        case "warn":
            return pal.warn;
        case "crit":
            return pal.crit;
        case "info":
            return pal.info;
        default:
            return pal.neutral;
    }
}
export function withAlpha(hexOrRgb, alpha) {
    const clean = hexOrRgb.trim();
    if (clean.startsWith("#") && (clean.length === 7 || clean.length === 4)) {
        const full = clean.length === 4
            ? `#${clean[1]}${clean[1]}${clean[2]}${clean[2]}${clean[3]}${clean[3]}`
            : clean;
        const r = Number.parseInt(full.slice(1, 3), 16);
        const g = Number.parseInt(full.slice(3, 5), 16);
        const b = Number.parseInt(full.slice(5, 7), 16);
        return `rgba(${r}, ${g}, ${b}, ${clamp(alpha, 0, 1).toFixed(3)})`;
    }
    return clean;
}
export function prepareCanvas(canvas) {
    const rect = canvas.getBoundingClientRect();
    const w = Math.floor(rect.width > 0 ? rect.width : canvas.clientWidth);
    const h = Math.floor(rect.height > 0 ? rect.height : canvas.clientHeight);
    if (w <= 0 || h <= 0)
        return null;
    const rawDpr = typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1;
    const dpr = clamp(rawDpr, 1, 2.5);
    const targetW = Math.max(1, Math.round(w * dpr));
    const targetH = Math.max(1, Math.round(h * dpr));
    if (canvas.width !== targetW)
        canvas.width = targetW;
    if (canvas.height !== targetH)
        canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx)
        return null;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
}
function observeResize(target, onResize) {
    if (typeof ResizeObserver === "undefined")
        return () => { };
    const ro = new ResizeObserver(() => onResize());
    ro.observe(target);
    return () => ro.disconnect();
}
export function animateNumber(fromVal, toVal, durationMs, onStep, skip = false) {
    if (skip ||
        prefersReducedMotion() ||
        (typeof document !== "undefined" && document.hidden) ||
        typeof requestAnimationFrame !== "function" ||
        durationMs <= 0 ||
        Math.abs(toVal - fromVal) < 0.05) {
        onStep(toVal);
        return () => { };
    }
    let rafId = 0;
    let cancelled = false;
    let startTs = null;
    const tick = (nowTs) => {
        if (cancelled)
            return;
        if (startTs === null)
            startTs = nowTs;
        const t = clamp((nowTs - startTs) / durationMs, 0, 1);
        const eased = 1 - (1 - t) ** 3;
        onStep(fromVal + (toVal - fromVal) * eased);
        if (t < 1 && !cancelled) {
            rafId = requestAnimationFrame(tick);
        }
    };
    rafId = requestAnimationFrame(tick);
    return () => {
        cancelled = true;
        if (rafId && typeof cancelAnimationFrame === "function") {
            cancelAnimationFrame(rafId);
        }
    };
}
/** Fritsch-Carlson monotone cubic spline so curves never overshoot below zero. */
function tracePath(ctx, pts, smooth) {
    if (pts.length === 0)
        return;
    ctx.moveTo(pts[0].x, pts[0].y);
    if (!smooth || pts.length < 3) {
        for (let i = 1; i < pts.length; i += 1) {
            ctx.lineTo(pts[i].x, pts[i].y);
        }
        return;
    }
    const n = pts.length;
    const dx = [];
    const slopes = [];
    for (let i = 0; i < n - 1; i += 1) {
        const stepX = Math.max(0.0001, pts[i + 1].x - pts[i].x);
        dx.push(stepX);
        slopes.push((pts[i + 1].y - pts[i].y) / stepX);
    }
    const tangents = new Array(n).fill(0);
    tangents[0] = slopes[0];
    tangents[n - 1] = slopes[n - 2];
    for (let i = 1; i < n - 1; i += 1) {
        const m0 = slopes[i - 1];
        const m1 = slopes[i];
        if (m0 * m1 <= 0) {
            tangents[i] = 0;
        }
        else {
            tangents[i] = (m0 + m1) / 2;
        }
    }
    for (let i = 0; i < n - 1; i += 1) {
        const m = slopes[i];
        if (Math.abs(m) < 1e-9) {
            tangents[i] = 0;
            tangents[i + 1] = 0;
            continue;
        }
        const a = tangents[i] / m;
        const b = tangents[i + 1] / m;
        const hyp = Math.hypot(a, b);
        if (hyp > 3) {
            const scale = 3 / hyp;
            tangents[i] = scale * a * m;
            tangents[i + 1] = scale * b * m;
        }
    }
    for (let i = 0; i < n - 1; i += 1) {
        const h = dx[i] / 3;
        ctx.bezierCurveTo(pts[i].x + h, pts[i].y + tangents[i] * h, pts[i + 1].x - h, pts[i + 1].y - tangents[i + 1] * h, pts[i + 1].x, pts[i + 1].y);
    }
}
function drawEmptyCanvas(ctx, w, h, text, pal) {
    ctx.fillStyle = pal.muted;
    ctx.font = `500 12px ${pal.fontSans}`;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(text, w / 2, h / 2);
}
function positionTooltip(tip, hostW, hostH, px, py) {
    const tipW = 190;
    const tipH = 88;
    const left = px + 14 + tipW > hostW ? Math.max(6, px - tipW - 10) : px + 14;
    const top = py + 12 + tipH > hostH ? Math.max(6, py - tipH - 8) : Math.max(6, py + 10);
    setStyles(tip, { left: `${Math.round(left)}px`, top: `${Math.round(top)}px` });
}
export function mountLineChart(container, initial) {
    clear(container);
    let opts = initial;
    const canvas = el("canvas", {
        attrs: { role: "img", "aria-label": opts.ariaLabel ?? "Telemetry timeline chart" },
    });
    const tooltip = el("div", { cls: "chart-tooltip", attrs: { role: "status" } });
    const zoomBtn = el("button", {
        cls: "btn btn-xs chart-zoom-btn",
        text: "Reset zoom",
        attrs: { type: "button" },
    });
    container.appendChild(canvas);
    container.appendChild(tooltip);
    container.appendChild(zoomBtn);
    const pad = { top: 16, right: 16, bottom: 26, left: 58 };
    let hoverIdx = null;
    let dragStartX = null;
    let dragCurrX = null;
    let zoomRange = initial.initialZoom ?? null;
    let lastW = 0;
    let lastH = 0;
    let lastPadLeft = pad.left;
    const getLen = () => {
        if (opts.timestamps)
            return opts.timestamps.length;
        if (opts.labels)
            return opts.labels.length;
        return opts.series.reduce((acc, s) => Math.max(acc, s.points.length), 0);
    };
    const getWindow = () => {
        const len = getLen();
        if (len <= 0)
            return [0, 0];
        if (!zoomRange)
            return [0, len - 1];
        const lo = clamp(zoomRange[0], 0, len - 1);
        const hi = clamp(zoomRange[1], lo, len - 1);
        return [lo, hi];
    };
    const labelFor = (idx, spanMs) => {
        if (opts.formatX)
            return opts.formatX(idx);
        if (opts.labels && opts.labels[idx] !== undefined)
            return opts.labels[idx];
        if (opts.timestamps && opts.timestamps[idx] !== undefined) {
            return fmtAxisTime(opts.timestamps[idx], spanMs);
        }
        return `#${idx + 1}`;
    };
    const render = () => {
        const prep = prepareCanvas(canvas);
        if (!prep)
            return;
        const { ctx, w, h } = prep;
        lastW = w;
        lastH = h;
        const pal = getChartPalette();
        const len = getLen();
        const plotH = h - pad.top - pad.bottom;
        if (w - pad.left - pad.right <= 4 || plotH <= 4)
            return;
        zoomBtn.classList.toggle("is-visible", zoomRange !== null);
        if (len === 0 || opts.series.length === 0) {
            drawEmptyCanvas(ctx, w, h, opts.emptyText ?? "No data yet", pal);
            return;
        }
        const [startIdx, endIdx] = getWindow();
        const spanCount = Math.max(1, endIdx - startIdx);
        const spanMs = opts.timestamps && opts.timestamps.length > 1
            ? Math.max(1000, opts.timestamps[endIdx] - opts.timestamps[startIdx])
            : 60_000;
        let loY = opts.minY ?? 0;
        let hiY = opts.maxY ?? Number.NEGATIVE_INFINITY;
        if (opts.maxY === undefined) {
            for (const s of opts.series) {
                for (let i = startIdx; i <= endIdx; i += 1) {
                    const v = s.points[i];
                    if (typeof v === "number" && Number.isFinite(v) && v > hiY)
                        hiY = v;
                }
            }
            if (opts.thresholds) {
                for (const th of opts.thresholds) {
                    if (th.level > hiY && hiY >= th.level * 0.45)
                        hiY = th.level * 1.1;
                }
            }
            if (!Number.isFinite(hiY) || hiY <= loY) {
                hiY = loY + 4;
            }
            else {
                hiY = loY + (hiY - loY) * 1.12;
            }
        }
        if (hiY <= loY)
            hiY = loY + 4;
        // Measure Y-axis labels so wide values (like "427 MiB/s") never clip on the left.
        const yTicks = 4;
        ctx.font = `500 10.5px ${pal.fontMono}`;
        const yLabels = [];
        let maxYLabelW = 0;
        for (let t = 0; t <= yTicks; t += 1) {
            const lbl = opts.formatY(loY + (hiY - loY) * (t / yTicks));
            yLabels.push(lbl);
            const measured = ctx.measureText(lbl).width;
            if (measured > maxYLabelW)
                maxYLabelW = measured;
        }
        const padLeft = Math.max(58, Math.ceil(maxYLabelW) + 14);
        lastPadLeft = padLeft;
        const plotW = w - padLeft - pad.right;
        if (plotW <= 4)
            return;
        const xOf = (idx) => startIdx === endIdx ? padLeft + plotW / 2 : padLeft + ((idx - startIdx) / spanCount) * plotW;
        const yOf = (val) => pad.top + plotH - clamp((val - loY) / (hiY - loY), 0, 1) * plotH;
        // Horizontal gridlines & Y labels
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        for (let t = 0; t <= yTicks; t += 1) {
            const frac = t / yTicks;
            const y = Math.round(pad.top + plotH - frac * plotH) + 0.5;
            ctx.strokeStyle = pal.grid;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(padLeft, y);
            ctx.lineTo(padLeft + plotW, y);
            ctx.stroke();
            ctx.fillStyle = pal.axis;
            ctx.fillText(yLabels[t], padLeft - 8, y);
        }
        // X axis labels: deduplicate and enforce >= 72px spacing without edge clipping.
        ctx.textBaseline = "top";
        ctx.fillStyle = pal.axis;
        const xY = pad.top + plotH + 7;
        if (startIdx === endIdx) {
            ctx.textAlign = "center";
            ctx.fillText(labelFor(startIdx, spanMs), xOf(startIdx), xY);
        }
        else {
            const firstLbl = labelFor(startIdx, spanMs);
            const lastLbl = labelFor(endIdx, spanMs);
            const firstW = ctx.measureText(firstLbl).width;
            const lastW = ctx.measureText(lastLbl).width;
            const minGap = 72;
            const firstRight = padLeft + firstW;
            const lastLeft = padLeft + plotW - lastW;
            ctx.textAlign = "left";
            ctx.fillText(firstLbl, padLeft, xY);
            const drawLast = lastLbl !== firstLbl && lastLeft >= firstRight + 16 && plotW >= minGap;
            if (drawLast) {
                ctx.textAlign = "right";
                ctx.fillText(lastLbl, padLeft + plotW, xY);
            }
            const maxSlots = Math.min(endIdx - startIdx + 1, Math.max(2, Math.floor(plotW / minGap) + 1));
            const seenLabels = new Set([firstLbl]);
            if (drawLast)
                seenLabels.add(lastLbl);
            let prevRight = firstRight;
            for (let t = 1; t < maxSlots - 1; t += 1) {
                const idx = Math.round(startIdx + (t / (maxSlots - 1)) * (endIdx - startIdx));
                if (idx <= startIdx || idx >= endIdx)
                    continue;
                const lbl = labelFor(idx, spanMs);
                if (seenLabels.has(lbl))
                    continue;
                const tw = ctx.measureText(lbl).width;
                const cx = xOf(idx);
                const left = cx - tw / 2;
                const right = cx + tw / 2;
                if (left < prevRight + 16)
                    continue;
                if (drawLast && right > lastLeft - 16)
                    continue;
                ctx.textAlign = "center";
                ctx.fillText(lbl, cx, xY);
                seenLabels.add(lbl);
                prevRight = right;
            }
        }
        // Reference threshold dashed lines (labels rendered after curves for legibility)
        if (opts.thresholds) {
            for (const th of opts.thresholds) {
                if (th.level < loY || th.level > hiY)
                    continue;
                const y = Math.round(yOf(th.level)) + 0.5;
                const col = th.color ?? toneColor(pal, th.tone ?? "warn");
                ctx.save();
                ctx.strokeStyle = withAlpha(col, 0.72);
                ctx.lineWidth = 1;
                ctx.setLineDash([4, 4]);
                ctx.beginPath();
                ctx.moveTo(padLeft, y);
                ctx.lineTo(padLeft + plotW, y);
                ctx.stroke();
                ctx.restore();
            }
        }
        // Series curves
        const smooth = opts.smooth ?? true;
        opts.series.forEach((s, sIdx) => {
            const col = s.color ?? pal.series[sIdx % pal.series.length];
            const segments = [];
            let cur = [];
            for (let i = startIdx; i <= endIdx; i += 1) {
                const v = s.points[i];
                if (typeof v === "number" && Number.isFinite(v)) {
                    cur.push({ x: xOf(i), y: yOf(v) });
                }
                else if (cur.length > 0) {
                    segments.push(cur);
                    cur = [];
                }
            }
            if (cur.length > 0)
                segments.push(cur);
            for (const seg of segments) {
                if (s.fill && seg.length >= 2) {
                    const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
                    grad.addColorStop(0, withAlpha(col, 0.24));
                    grad.addColorStop(1, withAlpha(col, 0.0));
                    ctx.beginPath();
                    tracePath(ctx, seg, smooth);
                    ctx.lineTo(seg[seg.length - 1].x, pad.top + plotH);
                    ctx.lineTo(seg[0].x, pad.top + plotH);
                    ctx.closePath();
                    ctx.fillStyle = grad;
                    ctx.fill();
                }
                ctx.save();
                ctx.strokeStyle = col;
                ctx.lineWidth = s.lineWidth ?? 1.9;
                ctx.lineJoin = "round";
                ctx.lineCap = "round";
                if (s.dashed)
                    ctx.setLineDash([5, 4]);
                ctx.beginPath();
                if (seg.length === 1) {
                    ctx.arc(seg[0].x, seg[0].y, 2.5, 0, Math.PI * 2);
                    ctx.fillStyle = col;
                    ctx.fill();
                }
                else {
                    tracePath(ctx, seg, smooth);
                    ctx.stroke();
                }
                ctx.restore();
            }
        });
        // Threshold labels drawn above curves with a semi-opaque surface pill backdrop
        if (opts.thresholds) {
            for (const th of opts.thresholds) {
                if (th.level < loY || th.level > hiY)
                    continue;
                const y = Math.round(yOf(th.level)) + 0.5;
                const col = th.color ?? toneColor(pal, th.tone ?? "warn");
                ctx.save();
                ctx.font = `600 10px ${pal.fontMono}`;
                const tw = Math.ceil(ctx.measureText(th.label).width);
                const pillW = tw + 10;
                const pillH = 15;
                const pillX = padLeft + plotW - pillW - 2;
                const pillY = Math.max(pad.top, y - pillH - 4);
                ctx.fillStyle = withAlpha(pal.surface, 0.9);
                ctx.fillRect(pillX, pillY, pillW, pillH);
                ctx.strokeStyle = withAlpha(col, 0.38);
                ctx.lineWidth = 1;
                ctx.strokeRect(pillX + 0.5, pillY + 0.5, pillW - 1, pillH - 1);
                ctx.fillStyle = col;
                ctx.textAlign = "right";
                ctx.textBaseline = "middle";
                ctx.fillText(th.label, pillX + pillW - 5, pillY + pillH / 2 + 0.5);
                ctx.restore();
            }
        }
        // Event markers (for example O_TRUNC drop points)
        if (opts.markers && opts.series.length > 0) {
            for (const mk of opts.markers) {
                if (mk.index < startIdx || mk.index > endIdx)
                    continue;
                const v = opts.series[0].points[mk.index];
                if (typeof v !== "number" || !Number.isFinite(v))
                    continue;
                const mx = xOf(mk.index);
                const my = yOf(v);
                ctx.save();
                ctx.strokeStyle = withAlpha(mk.color, 0.45);
                ctx.lineWidth = 1;
                ctx.beginPath();
                ctx.moveTo(mx, pad.top);
                ctx.lineTo(mx, pad.top + plotH);
                ctx.stroke();
                ctx.fillStyle = mk.color;
                ctx.beginPath();
                ctx.arc(mx, my, 4.5, 0, Math.PI * 2);
                ctx.fill();
                ctx.restore();
            }
        }
        // Drag-zoom selection band
        if (dragStartX !== null && dragCurrX !== null && Math.abs(dragCurrX - dragStartX) > 4) {
            const rx = clamp(Math.min(dragStartX, dragCurrX), padLeft, padLeft + plotW);
            const rw = clamp(Math.max(dragStartX, dragCurrX), padLeft, padLeft + plotW) - rx;
            ctx.fillStyle = withAlpha(pal.accent, 0.16);
            ctx.fillRect(rx, pad.top, rw, plotH);
            ctx.strokeStyle = withAlpha(pal.accent, 0.7);
            ctx.lineWidth = 1;
            ctx.strokeRect(rx, pad.top, rw, plotH);
        }
        // Hover crosshair
        if (hoverIdx !== null && hoverIdx >= startIdx && hoverIdx <= endIdx) {
            const hx = Math.round(xOf(hoverIdx)) + 0.5;
            ctx.save();
            ctx.strokeStyle = withAlpha(pal.ink, 0.28);
            ctx.lineWidth = 1;
            ctx.setLineDash([3, 3]);
            ctx.beginPath();
            ctx.moveTo(hx, pad.top);
            ctx.lineTo(hx, pad.top + plotH);
            ctx.stroke();
            ctx.setLineDash([]);
            opts.series.forEach((s, sIdx) => {
                const v = s.points[hoverIdx];
                if (typeof v !== "number" || !Number.isFinite(v))
                    return;
                const col = s.color ?? pal.series[sIdx % pal.series.length];
                const hy = yOf(v);
                ctx.fillStyle = pal.surface;
                ctx.beginPath();
                ctx.arc(hx, hy, 4.5, 0, Math.PI * 2);
                ctx.fill();
                ctx.strokeStyle = col;
                ctx.lineWidth = 2;
                ctx.stroke();
            });
            ctx.restore();
        }
    };
    const indexFromClientX = (clientX) => {
        const rect = canvas.getBoundingClientRect();
        const w = rect.width > 0 ? rect.width : lastW;
        const plotW = w - lastPadLeft - pad.right;
        const len = getLen();
        if (plotW <= 0 || len <= 0)
            return null;
        const localX = clientX - rect.left;
        const [startIdx, endIdx] = getWindow();
        const frac = clamp((localX - lastPadLeft) / plotW, 0, 1);
        const idx = Math.round(startIdx + frac * (endIdx - startIdx));
        return { idx, localX, localY: 0 };
    };
    const updateTooltip = (idx, localX, localY) => {
        const pal = getChartPalette();
        const [startIdx, endIdx] = getWindow();
        const spanMs = opts.timestamps && opts.timestamps.length > 1
            ? Math.max(1000, opts.timestamps[endIdx] - opts.timestamps[startIdx])
            : 60_000;
        clear(tooltip);
        tooltip.appendChild(el("div", { cls: "chart-tooltip-title", text: labelFor(idx, spanMs) }));
        opts.series.forEach((s, sIdx) => {
            const col = s.color ?? pal.series[sIdx % pal.series.length];
            const v = s.points[idx];
            const formatted = typeof v === "number" && Number.isFinite(v) ? opts.formatY(v) : "—";
            const swatch = el("span", { cls: "legend-swatch", styles: { "background-color": col } });
            tooltip.appendChild(el("div", { cls: "chart-tooltip-row" }, el("span", { cls: "row", styles: { gap: "6px" } }, swatch, el("span", { cls: "muted", text: s.label })), el("span", { cls: "mono", text: formatted })));
        });
        const mk = opts.markers?.find((m) => m.index === idx && m.label);
        if (mk?.label) {
            tooltip.appendChild(el("div", { cls: "xsmall", text: mk.label, styles: { color: mk.color } }));
        }
        tooltip.classList.add("is-visible");
        positionTooltip(tooltip, lastW || 300, lastH || 200, localX, localY);
    };
    const onMove = (ev) => {
        const hit = indexFromClientX(ev.clientX);
        if (!hit)
            return;
        const rect = canvas.getBoundingClientRect();
        const localY = ev.clientY - rect.top;
        if (dragStartX !== null) {
            dragCurrX = hit.localX;
        }
        hoverIdx = hit.idx;
        container.setAttribute("data-chart-active", "true");
        updateTooltip(hit.idx, hit.localX, localY);
        render();
    };
    const onLeave = () => {
        hoverIdx = null;
        dragStartX = null;
        dragCurrX = null;
        container.removeAttribute("data-chart-active");
        tooltip.classList.remove("is-visible");
        render();
    };
    const onDown = (ev) => {
        if (opts.zoomable === false || ev.button !== 0)
            return;
        const hit = indexFromClientX(ev.clientX);
        if (!hit)
            return;
        dragStartX = hit.localX;
        dragCurrX = hit.localX;
        container.setAttribute("data-chart-active", "true");
    };
    const onUp = (ev) => {
        if (dragStartX === null)
            return;
        const rect = canvas.getBoundingClientRect();
        const startHit = indexFromClientX(rect.left + dragStartX);
        const endHit = indexFromClientX(ev.clientX);
        const dist = Math.abs(ev.clientX - rect.left - dragStartX);
        dragStartX = null;
        dragCurrX = null;
        if (hoverIdx === null)
            container.removeAttribute("data-chart-active");
        if (dist >= 12 && startHit && endHit && startHit.idx !== endHit.idx) {
            zoomRange = [Math.min(startHit.idx, endHit.idx), Math.max(startHit.idx, endHit.idx)];
            opts.onZoomChange?.(zoomRange);
        }
        render();
    };
    const resetZoom = () => {
        if (zoomRange !== null) {
            zoomRange = null;
            opts.onZoomChange?.(null);
        }
        render();
    };
    canvas.addEventListener("mousemove", onMove);
    canvas.addEventListener("mouseleave", onLeave);
    canvas.addEventListener("mousedown", onDown);
    canvas.addEventListener("mouseup", onUp);
    canvas.addEventListener("dblclick", resetZoom);
    zoomBtn.addEventListener("click", resetZoom);
    const stopResize = observeResize(container, render);
    render();
    return {
        update(next) {
            opts = next;
            const len = getLen();
            if (zoomRange && zoomRange[1] >= len) {
                zoomRange = null;
                opts.onZoomChange?.(null);
            }
            render();
        },
        resetZoom,
        getZoomRange: () => zoomRange,
        destroy() {
            stopResize();
            container.removeAttribute("data-chart-active");
            canvas.removeEventListener("mousemove", onMove);
            canvas.removeEventListener("mouseleave", onLeave);
            canvas.removeEventListener("mousedown", onDown);
            canvas.removeEventListener("mouseup", onUp);
            canvas.removeEventListener("dblclick", resetZoom);
            zoomBtn.removeEventListener("click", resetZoom);
        },
    };
}
export function mountSparkline(container, values, opts = {}) {
    clear(container);
    const canvas = el("canvas", { attrs: { "aria-hidden": "true" } });
    container.appendChild(canvas);
    const render = () => {
        const prep = prepareCanvas(canvas);
        if (!prep)
            return;
        const { ctx, w, h } = prep;
        const pal = getChartPalette();
        const col = opts.color ?? (opts.tone ? toneColor(pal, opts.tone) : pal.accent);
        if (values.length === 0) {
            ctx.strokeStyle = pal.track;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(2, h / 2);
            ctx.lineTo(w - 2, h / 2);
            ctx.stroke();
            return;
        }
        const padY = 4;
        const padX = 3;
        const lo = opts.minY ?? 0;
        const rawHi = opts.maxY ?? Math.max(...values, lo + 1);
        const hi = rawHi <= lo ? lo + 1 : rawHi;
        const pts = values.map((v, idx) => ({
            x: values.length === 1 ? w / 2 : padX + (idx / (values.length - 1)) * (w - padX * 2),
            y: padY + (h - padY * 2) * (1 - clamp((v - lo) / (hi - lo), 0, 1)),
        }));
        if (pts.length >= 2) {
            const grad = ctx.createLinearGradient(0, padY, 0, h);
            grad.addColorStop(0, withAlpha(col, 0.28));
            grad.addColorStop(1, withAlpha(col, 0));
            ctx.beginPath();
            tracePath(ctx, pts, true);
            ctx.lineTo(pts[pts.length - 1].x, h);
            ctx.lineTo(pts[0].x, h);
            ctx.closePath();
            ctx.fillStyle = grad;
            ctx.fill();
            ctx.strokeStyle = col;
            ctx.lineWidth = 1.6;
            ctx.lineJoin = "round";
            ctx.beginPath();
            tracePath(ctx, pts, true);
            ctx.stroke();
        }
        const last = pts[pts.length - 1];
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.arc(last.x, last.y, 2.3, 0, Math.PI * 2);
        ctx.fill();
    };
    const stopResize = observeResize(container, render);
    render();
    return { destroy: stopResize };
}
export function mountHealthGauge(container, opts) {
    clear(container);
    const canvas = el("canvas", {
        attrs: { role: "img", "aria-label": `Health score ${Math.round(opts.score)} of 100, ${opts.gradeLabel}` },
    });
    container.appendChild(canvas);
    let shownScore = clamp(opts.fromScore ?? opts.score, 0, 100);
    const render = () => {
        const prep = prepareCanvas(canvas);
        if (!prep)
            return;
        const { ctx, w, h } = prep;
        const pal = getChartPalette();
        const radius = Math.min(w * 0.44, h * 0.52) - 10;
        if (radius <= 12)
            return;
        const cx = w / 2;
        const cy = h * 0.57;
        const startAngle = Math.PI * 0.78;
        const sweep = Math.PI * 1.44;
        const col = toneColor(pal, opts.tone);
        // Outer hairline arc
        ctx.strokeStyle = pal.track;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(cx, cy, radius + 6, startAngle, startAngle + sweep, false);
        ctx.stroke();
        // Precision tick segments drawn strictly with translate + rotate
        const segCount = 32;
        const activeCount = Math.round((clamp(shownScore, 0, 100) / 100) * segCount);
        const innerR = radius - 14;
        const outerR = radius;
        for (let i = 0; i < segCount; i += 1) {
            const frac = i / (segCount - 1);
            const angle = startAngle + frac * sweep;
            const isActive = i < activeCount;
            ctx.save();
            ctx.translate(cx, cy);
            ctx.rotate(angle);
            ctx.strokeStyle = isActive ? col : pal.track;
            ctx.lineWidth = i % 4 === 0 ? 3.4 : 2.6;
            ctx.lineCap = "round";
            ctx.beginPath();
            ctx.moveTo(i % 4 === 0 ? innerR - 2 : innerR, 0);
            ctx.lineTo(outerR, 0);
            ctx.stroke();
            ctx.restore();
        }
        // Active pointer bead on the outer hairline ring
        const ptrAngle = startAngle + (clamp(shownScore, 0, 100) / 100) * sweep;
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(ptrAngle);
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.arc(radius + 6, 0, 3.6, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
        // Center score readout
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = pal.ink;
        ctx.font = `700 ${Math.round(clamp(radius * 0.56, 28, 46))}px ${pal.fontSans}`;
        ctx.fillText(String(Math.round(shownScore)), cx, cy - 6);
        ctx.fillStyle = col;
        ctx.font = `600 12.5px ${pal.fontSans}`;
        ctx.fillText(opts.gradeLabel, cx, cy + 24);
        ctx.fillStyle = pal.muted;
        ctx.font = `500 11px ${pal.fontMono}`;
        ctx.fillText(opts.subtitle, cx, cy + 42);
    };
    const stopResize = observeResize(container, render);
    const cancelAnim = animateNumber(shownScore, clamp(opts.score, 0, 100), 360, (cur) => {
        shownScore = cur;
        render();
    }, opts.animate === false);
    return {
        destroy() {
            cancelAnim();
            stopResize();
        },
    };
}
export function mountDualRingGauge(container, opts) {
    clear(container);
    const canvas = el("canvas", {
        attrs: { role: "img", "aria-label": `${opts.outerLabel} and ${opts.innerLabel} gauge` },
    });
    container.appendChild(canvas);
    const render = () => {
        const prep = prepareCanvas(canvas);
        if (!prep)
            return;
        const { ctx, w, h } = prep;
        const pal = getChartPalette();
        const outerR = Math.min(w, h) / 2 - 14;
        const innerR = outerR - 17;
        if (outerR <= 18 || innerR <= 6)
            return;
        const cx = w / 2;
        const cy = h / 2;
        const start = -Math.PI / 2;
        const full = Math.PI * 2;
        // Subtle radial quarter ticks via rotate
        for (let i = 0; i < 12; i += 1) {
            ctx.save();
            ctx.translate(cx, cy);
            ctx.rotate(start + (i / 12) * full);
            ctx.strokeStyle = pal.grid;
            ctx.lineWidth = i % 3 === 0 ? 1.5 : 1;
            ctx.beginPath();
            ctx.moveTo(outerR + 6, 0);
            ctx.lineTo(outerR + 10, 0);
            ctx.stroke();
            ctx.restore();
        }
        const drawRing = (r, pctVal, tone, width) => {
            ctx.lineCap = "round";
            ctx.strokeStyle = pal.track;
            ctx.lineWidth = width;
            ctx.beginPath();
            ctx.arc(cx, cy, r, 0, full, false);
            ctx.stroke();
            if (pctVal !== null && Number.isFinite(pctVal) && pctVal > 0) {
                const frac = clamp(pctVal / 100, 0.008, 1);
                ctx.strokeStyle = toneColor(pal, tone);
                ctx.beginPath();
                ctx.arc(cx, cy, r, start, start + frac * full, false);
                ctx.stroke();
            }
        };
        drawRing(outerR, opts.outerPct, opts.outerTone, 10);
        drawRing(innerR, opts.innerPct, opts.innerTone, 8);
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = pal.ink;
        ctx.font = `700 22px ${pal.fontSans}`;
        ctx.fillText(opts.centerPrimary, cx, cy - 7);
        ctx.fillStyle = pal.muted;
        ctx.font = `500 10.5px ${pal.fontMono}`;
        ctx.fillText(opts.centerSecondary, cx, cy + 13);
    };
    const stopResize = observeResize(container, render);
    render();
    return { destroy: stopResize };
}
export function mountDonutChart(container, opts) {
    clear(container);
    const canvas = el("canvas", { attrs: { role: "img", "aria-label": opts.centerLabel } });
    const tooltip = el("div", { cls: "chart-tooltip" });
    container.appendChild(canvas);
    container.appendChild(tooltip);
    let hoverSlice = -1;
    let lastGeom = null;
    const render = () => {
        const prep = prepareCanvas(canvas);
        if (!prep)
            return;
        const { ctx, w, h } = prep;
        const pal = getChartPalette();
        const outerR = Math.min(w, h) / 2 - 8;
        const innerR = outerR * 0.62;
        if (outerR <= 10 || innerR <= 4)
            return;
        const cx = w / 2;
        const cy = h / 2;
        const sumVal = opts.slices.reduce((acc, s) => acc + Math.max(0, s.amount), 0);
        if (sumVal <= 0) {
            lastGeom = null;
            ctx.strokeStyle = pal.track;
            ctx.lineWidth = outerR - innerR;
            ctx.beginPath();
            ctx.arc(cx, cy, (outerR + innerR) / 2, 0, Math.PI * 2);
            ctx.stroke();
            drawEmptyCanvas(ctx, w, h, opts.emptyText ?? "No data yet", pal);
            return;
        }
        const spans = [];
        let angle = -Math.PI / 2;
        const midR = (outerR + innerR) / 2;
        const thickness = outerR - innerR;
        opts.slices.forEach((s, idx) => {
            const amt = Math.max(0, s.amount);
            if (amt <= 0)
                return;
            const sweep = (amt / sumVal) * Math.PI * 2;
            const col = s.color ?? pal.series[idx % pal.series.length];
            ctx.beginPath();
            ctx.strokeStyle = col;
            ctx.lineWidth = hoverSlice === idx ? thickness + 5 : thickness;
            ctx.arc(cx, cy, midR, angle, angle + Math.max(0.01, sweep - 0.015), false);
            ctx.stroke();
            spans.push([angle, angle + sweep, idx]);
            angle += sweep;
        });
        lastGeom = { cx, cy, outerR, innerR, spans };
        const active = hoverSlice >= 0 ? opts.slices[hoverSlice] : null;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = pal.ink;
        ctx.font = `700 14px ${pal.fontMono}`;
        ctx.fillText(opts.formatVal(active ? active.amount : sumVal), cx, cy - 6);
        ctx.fillStyle = pal.muted;
        ctx.font = `500 10.5px ${pal.fontSans}`;
        ctx.fillText(active ? active.label : opts.centerLabel, cx, cy + 12);
    };
    const onMove = (ev) => {
        if (!lastGeom)
            return;
        const rect = canvas.getBoundingClientRect();
        const lx = ev.clientX - rect.left;
        const ly = ev.clientY - rect.top;
        const dist = Math.hypot(lx - lastGeom.cx, ly - lastGeom.cy);
        let found = -1;
        if (dist >= lastGeom.innerR - 4 && dist <= lastGeom.outerR + 6) {
            let ang = Math.atan2(ly - lastGeom.cy, lx - lastGeom.cx);
            if (ang < -Math.PI / 2)
                ang += Math.PI * 2;
            for (const [a0, a1, idx] of lastGeom.spans) {
                if (ang >= a0 && ang <= a1) {
                    found = idx;
                    break;
                }
            }
        }
        if (found !== hoverSlice) {
            hoverSlice = found;
            render();
        }
        if (found >= 0) {
            const s = opts.slices[found];
            clear(tooltip);
            tooltip.appendChild(el("div", { cls: "chart-tooltip-title", text: s.label }));
            tooltip.appendChild(el("div", { cls: "mono", text: opts.formatVal(s.amount) }));
            tooltip.classList.add("is-visible");
            positionTooltip(tooltip, rect.width || 180, rect.height || 180, lx, ly);
        }
        else {
            tooltip.classList.remove("is-visible");
        }
    };
    const onLeave = () => {
        hoverSlice = -1;
        tooltip.classList.remove("is-visible");
        render();
    };
    canvas.addEventListener("mousemove", onMove);
    canvas.addEventListener("mouseleave", onLeave);
    const stopResize = observeResize(container, render);
    render();
    return {
        destroy() {
            stopResize();
            canvas.removeEventListener("mousemove", onMove);
            canvas.removeEventListener("mouseleave", onLeave);
        },
    };
}
export function mountBarChart(container, opts) {
    clear(container);
    const canvas = el("canvas", {
        attrs: { role: "img", "aria-label": opts.ariaLabel ?? "Bar comparison chart" },
    });
    const tooltip = el("div", { cls: "chart-tooltip" });
    container.appendChild(canvas);
    container.appendChild(tooltip);
    const pad = { top: 20, right: 14, bottom: 28, left: 62 };
    let hoverIdx = -1;
    let boxes = [];
    let lastW = 0;
    let lastH = 0;
    const render = () => {
        const prep = prepareCanvas(canvas);
        if (!prep)
            return;
        const { ctx, w, h } = prep;
        lastW = w;
        lastH = h;
        const pal = getChartPalette();
        const plotH = h - pad.top - pad.bottom;
        if (w - pad.left - pad.right <= 4 || plotH <= 4)
            return;
        if (opts.items.length === 0) {
            boxes = [];
            drawEmptyCanvas(ctx, w, h, opts.emptyText ?? "No data yet", pal);
            return;
        }
        const hasSecondary = opts.items.some((it) => typeof it.secondary === "number");
        let hi = 0;
        for (const it of opts.items) {
            hi = Math.max(hi, it.amount, it.secondary ?? 0);
        }
        hi = hi <= 0 ? 1 : hi * 1.15;
        ctx.font = `500 10.5px ${pal.fontMono}`;
        const yLabels = [];
        let maxYLabelW = 0;
        for (let t = 0; t <= 3; t += 1) {
            const lbl = opts.formatY(hi * (t / 3));
            yLabels.push(lbl);
            const mw = ctx.measureText(lbl).width;
            if (mw > maxYLabelW)
                maxYLabelW = mw;
        }
        const padLeft = Math.max(58, Math.ceil(maxYLabelW) + 14);
        const plotW = w - padLeft - pad.right;
        if (plotW <= 4)
            return;
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        for (let t = 0; t <= 3; t += 1) {
            const frac = t / 3;
            const y = Math.round(pad.top + plotH - frac * plotH) + 0.5;
            ctx.strokeStyle = pal.grid;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(padLeft, y);
            ctx.lineTo(padLeft + plotW, y);
            ctx.stroke();
            ctx.fillStyle = pal.axis;
            ctx.fillText(yLabels[t], padLeft - 8, y);
        }
        const slotW = plotW / opts.items.length;
        const groupW = Math.min(54, slotW * 0.64);
        boxes = [];
        opts.items.forEach((it, idx) => {
            const gx = padLeft + idx * slotW + (slotW - groupW) / 2;
            boxes.push({ x: padLeft + idx * slotW, w: slotW, idx });
            const col = it.color ?? pal.series[idx % pal.series.length];
            const bw = hasSecondary ? groupW * 0.46 : groupW;
            const bh = clamp(it.amount / hi, 0, 1) * plotH;
            const by = pad.top + plotH - bh;
            ctx.fillStyle = hoverIdx === idx ? col : withAlpha(col, 0.86);
            ctx.fillRect(gx, by, Math.max(2, bw), Math.max(1, bh));
            if (hasSecondary && typeof it.secondary === "number") {
                const sh = clamp(it.secondary / hi, 0, 1) * plotH;
                const sy = pad.top + plotH - sh;
                ctx.fillStyle = withAlpha(pal.accent2, 0.72);
                ctx.fillRect(gx + bw + groupW * 0.08, sy, Math.max(2, bw), Math.max(1, sh));
            }
            if (opts.showValues) {
                ctx.fillStyle = pal.ink;
                ctx.font = `600 10.5px ${pal.fontMono}`;
                ctx.textAlign = "center";
                ctx.textBaseline = "bottom";
                ctx.fillText(opts.formatY(it.amount), gx + bw / 2, Math.max(11, by - 3));
            }
            ctx.fillStyle = pal.axis;
            ctx.font = `500 10.5px ${pal.fontSans}`;
            ctx.textAlign = "center";
            ctx.textBaseline = "top";
            const maxChars = Math.max(4, Math.floor(slotW / 6.5));
            const lbl = it.label.length > maxChars ? `${it.label.slice(0, maxChars - 1)}…` : it.label;
            ctx.fillText(lbl, padLeft + idx * slotW + slotW / 2, pad.top + plotH + 7);
        });
    };
    const onMove = (ev) => {
        const rect = canvas.getBoundingClientRect();
        const lx = ev.clientX - rect.left;
        const ly = ev.clientY - rect.top;
        const hit = boxes.find((b) => lx >= b.x && lx <= b.x + b.w);
        const nextIdx = hit ? hit.idx : -1;
        if (nextIdx !== hoverIdx) {
            hoverIdx = nextIdx;
            render();
        }
        if (nextIdx >= 0) {
            const it = opts.items[nextIdx];
            clear(tooltip);
            tooltip.appendChild(el("div", { cls: "chart-tooltip-title", text: it.label }));
            tooltip.appendChild(el("div", { cls: "chart-tooltip-row" }, el("span", { cls: "muted", text: opts.primaryLabel ?? "Amount" }), el("span", { cls: "mono", text: opts.formatY(it.amount) })));
            if (typeof it.secondary === "number") {
                tooltip.appendChild(el("div", { cls: "chart-tooltip-row" }, el("span", { cls: "muted", text: opts.secondaryLabel ?? "Secondary" }), el("span", { cls: "mono", text: opts.formatY(it.secondary) })));
            }
            if (it.note) {
                tooltip.appendChild(el("div", { cls: "xsmall muted", text: it.note }));
            }
            tooltip.classList.add("is-visible");
            positionTooltip(tooltip, lastW || 300, lastH || 200, lx, ly);
        }
        else {
            tooltip.classList.remove("is-visible");
        }
    };
    const onLeave = () => {
        hoverIdx = -1;
        tooltip.classList.remove("is-visible");
        render();
    };
    canvas.addEventListener("mousemove", onMove);
    canvas.addEventListener("mouseleave", onLeave);
    const stopResize = observeResize(container, render);
    render();
    return {
        destroy() {
            stopResize();
            canvas.removeEventListener("mousemove", onMove);
            canvas.removeEventListener("mouseleave", onLeave);
        },
    };
}
export function renderStackedRibbon(segments, sumOverride) {
    const sumVal = sumOverride ?? segments.reduce((acc, s) => acc + Math.max(0, s.amount), 0);
    const bar = el("div", { cls: "ribbon", attrs: { role: "img", "aria-label": "Proportional breakdown" } });
    const legend = el("div", { cls: "legend" });
    for (const seg of segments) {
        const share = sumVal > 0 ? clamp((Math.max(0, seg.amount) / sumVal) * 100, 0, 100) : 0;
        if (share > 0.15) {
            bar.appendChild(el("div", {
                cls: "ribbon-seg",
                title: `${seg.label}: ${seg.formatted} (${share.toFixed(1)}%)`,
                styles: { width: `${share.toFixed(2)}%`, "background-color": seg.color },
            }));
        }
        legend.appendChild(el("span", { cls: "legend-item" }, el("span", { cls: "legend-swatch", styles: { "background-color": seg.color } }), el("span", { text: seg.label }), el("span", { cls: "mono", text: seg.formatted })));
    }
    return el("div", { cls: "stack-sm" }, bar, legend);
}
export function renderTreemap(items) {
    const sumVal = items.reduce((acc, it) => acc + Math.max(0, it.amount), 0);
    const wrap = el("div", { cls: "treemap" });
    for (const it of items) {
        const share = sumVal > 0 ? Math.max(8, (Math.max(0, it.amount) / sumVal) * 100) : 25;
        wrap.appendChild(el("div", {
            cls: "treemap-cell",
            styles: { "flex-grow": share.toFixed(2), "flex-basis": `${Math.max(14, share * 0.65).toFixed(1)}%` },
            title: `${it.label}: ${it.formatted}`,
        }, el("span", { cls: "treemap-bar", styles: { "background-color": it.color } }), el("div", { cls: "row-between" }, el("strong", { cls: "small truncate", text: it.label }), el("span", { cls: "mono small", text: it.formatted })), el("div", { cls: "xsmall muted", text: it.sub })));
    }
    return wrap;
}
