// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// In-memory application state, live sparkline ring buffers, and fuzzy matcher.

import type {
  AgySubTab,
  AlertsResponse,
  AntigravityReport,
  AuditResponse,
  AuditVerifyResponse,
  AuthStatus,
  CyclePreflightResponse,
  Disposable,
  Edition,
  ExportFormat,
  HealthzResponse,
  HistoryResponse,
  PoliciesResponse,
  PolicyUpdateItem,
  ProcessesResponse,
  ProcessViewMode,
  QuarantineResponse,
  RuntimeSettings,
  Snapshot,
  SsdDetailResponse,
  StorageBenchmarkDetail,
  StorageResponse,
  StreamStatus,
  TimeRange,
  Tone,
  UiPrefs,
  ViewId,
  WorkspaceAuditResponse,
} from "./types.js";
import type { ApiClient } from "./api.js";
import { maskPath as formatMaskPath, maskText as formatMaskText } from "./format.js";
import { defaultPrefs } from "./prefs.js";

export const RING_MAX_POINTS = 60;

export interface LiveRings {
  timestamps: number[];
  cpuPct: number[];
  memPct: number[];
  swapBytes: number[];
  readBps: number[];
  writeBps: number[];
  swapoutBps: number[];
  agyFootprint: number[];
  netRxBps: number[];
  netTxBps: number[];
  cores: Map<number, number[]>;
}

export interface ProcessFilters {
  category: string;
  q: string;
  sort: string;
  order: "asc" | "desc";
  orphansOnly: boolean;
  viewMode: ProcessViewMode;
  expandedGroups: Set<string>;
}

export interface AlertFilters {
  state: string;
  severity: string;
  category: string;
}

export interface AppState {
  healthz: HealthzResponse | null;
  auth: AuthStatus | null;
  prefs: UiPrefs;
  activeView: ViewId;
  agyTab: AgySubTab;
  streamStatus: StreamStatus;
  streamAttempt: number;
  lastHeartbeatMs: number | null;
  mobileMenuOpen: boolean;

  snapshot: Snapshot | null;
  history: HistoryResponse | null;
  ssdDetail: SsdDetailResponse | null;
  antigravity: AntigravityReport | null;
  processes: ProcessesResponse | null;
  policies: PoliciesResponse | null;
  quarantine: QuarantineResponse | null;
  alerts: AlertsResponse | null;
  audit: AuditResponse | null;
  auditVerify: AuditVerifyResponse | null;
  storage: StorageResponse | null;
  settings: RuntimeSettings | null;
  lastBenchmark: StorageBenchmarkDetail | null;
  lastStorageMsg: string | null;

  rings: LiveRings;
  processFilters: ProcessFilters;
  alertFilters: AlertFilters;
  logSeverityFilter: string;
  selectedLogPaths: Set<string>;
  sqliteSort: { key: "db_bytes" | "wal_bytes" | "wal_to_db_ratio" | "freelist_bytes" | "page_size"; order: "asc" | "desc" };
  workspacePath: string;
  workspaceAudit: WorkspaceAuditResponse | null;
  whatIfGbPerDay: number | null;
  policyDrafts: Map<string, PolicyUpdateItem>;
  selectedCyclePids: Set<number>;
  cyclePreflight: CyclePreflightResponse | null;
  cycleForceIfBusy: boolean;
  chartZooms: Map<string, [number, number]>;
  openDisclosures: Set<string>;
  exportRedact: boolean;
  lastExportSha: { format: ExportFormat; sha256: string; filename: string } | null;
  viewErrors: Partial<Record<ViewId, string>>;
  loadingViews: Set<ViewId>;
}

export interface ToastOptions {
  title: string;
  message?: string;
  tone?: Tone;
  actionLabel?: string;
  onAction?: () => void;
  durationMs?: number;
}

export interface ViewContext {
  state: AppState;
  api: ApiClient;
  isAdmin: () => boolean;
  navigate: (view: ViewId, agyTab?: AgySubTab) => void;
  rerender: () => void;
  refreshView: (view?: ViewId) => Promise<void>;
  setTimeRange: (range: TimeRange) => Promise<void>;
  updatePrefs: (patch: Partial<UiPrefs>) => void;
  openProcess: (pid: number) => void;
  toast: (opts: ToastOptions) => void;
  registerCleanup: (item: Disposable | (() => void)) => void;
  signOut: () => Promise<void>;
  runExport: (format: ExportFormat, redact: boolean, copyOnly?: boolean) => Promise<void>;
  getEdition: () => Edition | null;
  mask: (text: string | null | undefined) => string;
  maskPath: (path: string | null | undefined) => string;
}

export function createMaskers(state: AppState): {
  mask: (text: string | null | undefined) => string;
  maskPath: (path: string | null | undefined) => string;
} {
  return {
    mask: (text) =>
      formatMaskText(
        text,
        state.prefs.privacyMask,
        state.snapshot?.host.hostname,
        state.snapshot?.host.username,
      ),
    maskPath: (path) => formatMaskPath(path, state.prefs.privacyMask),
  };
}

export function bindChartZoom(
  state: AppState,
  key: string,
): { initialZoom: [number, number] | null; onZoomChange: (range: [number, number] | null) => void } {
  return {
    initialZoom: state.chartZooms.get(key) ?? null,
    onZoomChange: (range) => {
      if (range) state.chartZooms.set(key, range);
      else state.chartZooms.delete(key);
    },
  };
}

export function createEmptyRings(): LiveRings {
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

function pushCapped(arr: number[], item: number, cap = RING_MAX_POINTS): void {
  arr.push(Number.isFinite(item) ? item : 0);
  if (arr.length > cap) {
    arr.splice(0, arr.length - cap);
  }
}

export function pushSnapshotRings(rings: LiveRings, snap: Snapshot): void {
  const lastTs = rings.timestamps[rings.timestamps.length - 1];
  if (lastTs !== undefined && lastTs === snap.captured_at_ms) return;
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

export function createInitialState(prefs: UiPrefs = defaultPrefs()): AppState {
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

export function resetSessionState(state: AppState): void {
  const keptPrefs = state.prefs;
  const keptHealthz = state.healthz;
  const fresh = createInitialState(keptPrefs);
  Object.assign(state, fresh);
  state.healthz = keptHealthz;
}

export function fuzzyScore(query: string, candidate: string): number {
  const needle = query.trim().toLowerCase();
  if (!needle) return 1;
  const hay = candidate.toLowerCase();
  if (hay === needle) return 1000;
  const subIdx = hay.indexOf(needle);
  if (subIdx !== -1) return 500 - subIdx;
  let score = 0;
  let hi = 0;
  let streak = 0;
  for (let ni = 0; ni < needle.length; ni += 1) {
    const ch = needle[ni];
    const found = hay.indexOf(ch, hi);
    if (found === -1) return 0;
    streak = found === hi ? streak + 1 : 1;
    score += 10 + streak * 4;
    hi = found + 1;
  }
  return score;
}
