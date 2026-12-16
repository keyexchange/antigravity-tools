// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// In-memory application state, live sparkline ring buffers, and fuzzy matcher.
import { maskPath as formatMaskPath, maskText as formatMaskText } from "./format.js";
import { defaultPrefs } from "./prefs.js";
export const RING_MAX_POINTS = 60;
export function createMaskers(state) {
    return {
        mask: (text) => formatMaskText(text, state.prefs.privacyMask, state.snapshot?.host.hostname, state.snapshot?.host.username),
        maskPath: (path) => formatMaskPath(path, state.prefs.privacyMask),
    };
}
export function bindChartZoom(state, key) {
    return {
        initialZoom: state.chartZooms.get(key) ?? null,
        onZoomChange: (range) => {
            if (range)
                state.chartZooms.set(key, range);
            else
                state.chartZooms.delete(key);
        },
    };
}
export function createEmptyRings() {
    return {
        timestamps: [],
        cpuPct: [],
        memPct: [],
        swapBytes: [],
        readBps: [],
        writeBps: [],
        swapoutBps: [],
        agyFootprint: [],
        netRxBps: [],
        netTxBps: [],
        cores: new Map(),
    };
}
function pushCapped(arr, item, cap = RING_MAX_POINTS) {
    arr.push(Number.isFinite(item) ? item : 0);
    if (arr.length > cap) {
        arr.splice(0, arr.length - cap);
    }
}
export function pushSnapshotRings(rings, snap) {
    const lastTs = rings.timestamps[rings.timestamps.length - 1];
    if (lastTs !== undefined && lastTs === snap.captured_at_ms)
        return;
    pushCapped(rings.timestamps, snap.captured_at_ms);
    pushCapped(rings.cpuPct, snap.cpu.total_pct);
    pushCapped(rings.memPct, snap.memory.used_pct);
    pushCapped(rings.swapBytes, snap.memory.swap_used_bytes);
    pushCapped(rings.readBps, snap.ssd.io.read_bps);
    pushCapped(rings.writeBps, snap.ssd.io.write_bps);
    pushCapped(rings.swapoutBps, snap.memory.swapout_bps);
    pushCapped(rings.agyFootprint, snap.processes_summary.agy_footprint_bytes);
    pushCapped(rings.netRxBps, snap.network.rx_bps);
    pushCapped(rings.netTxBps, snap.network.tx_bps);
    for (const core of snap.cpu.cores) {
        let bucket = rings.cores.get(core.core_index);
        if (!bucket) {
            bucket = [];
            rings.cores.set(core.core_index, bucket);
        }
        pushCapped(bucket, core.total_pct, 36);
    }
}
export function createInitialState(prefs = defaultPrefs()) {
    return {
        healthz: null,
        auth: null,
        prefs,
        activeView: "overview",
        agyTab: "versions",
        streamStatus: "offline",
        streamAttempt: 0,
        lastHeartbeatMs: null,
        mobileMenuOpen: false,
        snapshot: null,
        history: null,
        ssdDetail: null,
        antigravity: null,
        processes: null,
        policies: null,
        quarantine: null,
        alerts: null,
        audit: null,
        auditVerify: null,
        storage: null,
        settings: null,
        lastBenchmark: null,
        lastStorageMsg: null,
        rings: createEmptyRings(),
        processFilters: {
            category: "",
            q: "",
            sort: "phys_written_bytes",
            order: "desc",
            orphansOnly: false,
            viewMode: "flat",
            expandedGroups: new Set(),
        },
        alertFilters: {
            state: "",
            severity: "",
            category: "",
        },
        logSeverityFilter: "all",
        selectedLogPaths: new Set(),
        sqliteSort: { key: "wal_bytes", order: "desc" },
        workspacePath: "",
        workspaceAudit: null,
        whatIfGbPerDay: null,
        policyDrafts: new Map(),
        selectedCyclePids: new Set(),
        cyclePreflight: null,
        cycleForceIfBusy: false,
        chartZooms: new Map(),
        openDisclosures: new Set(),
        exportRedact: true,
        lastExportSha: null,
        viewErrors: {},
        loadingViews: new Set(),
    };
}
export function resetSessionState(state) {
    const keptPrefs = state.prefs;
    const keptHealthz = state.healthz;
    const fresh = createInitialState(keptPrefs);
    Object.assign(state, fresh);
    state.healthz = keptHealthz;
}
export function fuzzyScore(query, candidate) {
    const needle = query.trim().toLowerCase();
    if (!needle)
        return 1;
    const hay = candidate.toLowerCase();
    if (hay === needle)
        return 1000;
    const subIdx = hay.indexOf(needle);
    if (subIdx !== -1)
        return 500 - subIdx;
    let score = 0;
    let hi = 0;
    let streak = 0;
    for (let ni = 0; ni < needle.length; ni += 1) {
        const ch = needle[ni];
        const found = hay.indexOf(ch, hi);
        if (found === -1)
            return 0;
        streak = found === hi ? streak + 1 : 1;
        score += 10 + streak * 4;
        hi = found + 1;
    }
    return score;
}
