# Architecture and Design

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)
- **Contract:** [contracts/CONTRACT.md](../contracts/CONTRACT.md) · [contracts/openapi.yaml](../contracts/openapi.yaml) · [contracts/schema.sql](../contracts/schema.sql)

![System architecture and live data flow](assets/architecture-flow.svg)

## 1. Design Principles

1. **First, do no harm:** Live 1–2 s telemetry stays in RAM. Disk writes are coalesced into 4 KiB `STRICT, WITHOUT ROWID` SQLite transactions every 300 s under a 5 MiB/day self-write budget. Inspected Antigravity databases are never opened for writing.
2. **Real data only:** Every metric comes from a live kernel, hardware, process, or filesystem read. Missing sensors return `null` or `available: false` with a plain reason.
3. **One contract, two runtimes:** Python (`python/`, zero runtime dependencies) and Rust (`rust/`, `#![forbid(unsafe_code)]` outside isolated FFI) expose the exact same 33-path OpenAPI 3.1 surface, 12 CLI subcommands, and SQLite 3 file format, paired with the same compiled Vanilla TypeScript frontend (`web/`).
4. **Safe by default:** Loopback-only bind, authenticated APIs, strict CSP, `observe` guardrail mode, and `dry_run: true` on file remediation and service cycling.

## 2. Component Inventory and Status

| Component | Location | Status | Notes |
| :--- | :--- | :--- | :--- |
| Shared SQLite schema (13 tables) | `contracts/schema.sql` | `IMPLEMENTED` | Mirrored into `python/` and `rust/` with SHA-256 check |
| Public advisory matrix | `contracts/advisories.json` | `IMPLEMENTED` | 4 advisories, 6 nominal TBW presets |
| OpenAPI 3.1 specification | `contracts/openapi.yaml` | `IMPLEMENTED` | 33 HTTP/SSE/metrics paths |
| Python telemetry, scanner, store, server, CLI | `python/agy_guard/` | `IMPLEMENTED` | Python 3.11+ stdlib only; macOS + Linux |
| Rust core, store, server, CLI | `rust/crates/agy-guard-{core,store,server,cli}` | `IMPLEMENTED` | `#![forbid(unsafe_code)]`, verified in Linux container |
| Rust macOS native FFI crate | `rust/crates/agy-guard-darwin` | `IMPLEMENTED` | Zero external deps; `rlib` + `cdylib` |
| Rust POSIX helper crate | `rust/crates/agy-guard-sys` | `IMPLEMENTED` | Isolated `kill`/`geteuid`/`getppid`/`setpriority` FFI |
| Vanilla TypeScript UI (9 views, 3 themes) | `web/src/`, `web/public/` | `IMPLEMENTED` | Zero runtime deps; strict CSP; zero `innerHTML` |
| Cross-edition conformance suite | `contracts/conformance/test_conformance.py` | `IMPLEMENTED` | HTTP/SSE/security + bidirectional SQLite interop |
| Deployment templates | `deploy/` | `IMPLEMENTED` | Containers, Compose, `launchd`, `systemd`, Prometheus |
| Windows native SMART and process collector | — | `PLANNED` | Not included in v1.2.0 |
| Native OIDC/MFA and KMS secret provider | — | `PLANNED` | Use an authenticating proxy for remote multi-user access |
| Remote Turso/libSQL embedded replica sync | — | `PLANNED` | Schema is compatible; fleet scraping uses `/metrics` |

See [docs/verification/VERIFICATION.md](verification/VERIFICATION.md) for exact verification runs, coverage tables, benchmarks, and artifact SHA-256 digests.

## 3. Sequence Diagrams

### 3.1 Startup, Authentication, and Session Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as Vanilla TS UI
    participant GW as HTTP Gateway
    participant Auth as Auth & Rate Limiter

    User->>UI: Open http://127.0.0.1:8765
    UI->>GW: GET /api/v1/auth/status
    GW-->>UI: 200 {authenticated: false}
    User->>UI: Paste access token (never in URL) and submit
    UI->>GW: GET /api/v1/auth/csrf
    GW-->>UI: 200 {csrf_token} + Set-Cookie agy_guard_csrf
    UI->>GW: POST /api/v1/auth/login (X-CSRF-Token, {token})
    GW->>Auth: Check Host, Origin, rate limit, CSRF, constant-time token
    Auth-->>GW: OK (in-memory session: role=admin|viewer, session_id, session_csrf, 0 B disk)
    GW-->>UI: 200 {authenticated: true, role, csrf_token, expires_at_ms} + HttpOnly cookie
    UI->>GW: GET /api/v1/snapshot (immediate REST hydration)
    GW-->>UI: 200 Snapshot JSON
    UI->>GW: GET /api/v1/stream (SSE)
    GW-->>UI: event: snapshot (every sample interval)
```

### 3.2 Telemetry Collection and Write-Coalesced Flush

```mermaid
sequenceDiagram
    autonumber
    participant Loop as Sampler Loop (2 s)
    participant Probe as OS Probe (macOS/Linux)
    participant Ring as Tier 0 RAM Ring
    participant Guard as Policy Evaluator
    participant Gov as Self-Write Governor
    participant DB as SQLite 4 KiB WAL

    loop Every sample_interval_sec
        Loop->>Probe: Read CPU, RAM, swap, block I/O, procs (SMART cached 30 s)
        Probe-->>Loop: Raw counters
        Loop->>Loop: Compute deltas, leak slopes, WAF, health score
        Loop->>Ring: Push Snapshot + fold into pending 1m bucket (0 B disk)
        Loop->>Guard: Evaluate 14 policies (sustain + cooldown + Meeting Guard)
        opt New or escalated critical/warning alert
            Guard->>DB: Immediate upsert alert (deduped by fingerprint)
        end
    end

    loop Every flush_interval_sec (default 300 s)
        Loop->>Gov: Check self_write_daily < budget and critical_warning == 0
        alt Within budget and drive healthy
            Gov->>DB: Single BEGIN..COMMIT (1m, 1h, 1d, SMART delta, daily writers)
            DB-->>Gov: Commit OK; update self_write_daily
        else Over budget or NVMe critical warning
            Gov-->>Loop: Throttle non-critical flushes; keep serving from RAM
        end
    end
```

### 3.3 Live `O_TRUNC` and Write-Amplification Burst Probe

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant UI as Antigravity View
    participant GW as HTTP Gateway
    participant Scan as Forensic Scanner
    participant FS as task-*.log + rusage

    Admin->>UI: Click "Run burst probe"
    UI->>GW: POST /api/v1/antigravity/probe-log (X-CSRF-Token)
    GW->>Scan: Canonicalize path & verify inside gemini_roots
    Scan->>FS: Read baseline stat (size, inode) + agent phys/logical writes
    loop Every interval_ms (5..200 ms) up to duration_ms (<= 10 s)
        Scan->>FS: stat(path)
        alt Same inode and size < prev_size
            Scan->>Scan: Increment truncation_count (and zero_drop_count if 0)
        end
    end
    Scan->>FS: Read final agent phys/logical writes
    Scan->>Scan: Compute empirical_waf = phys_delta / max(net_delta, 1)
    Scan-->>GW: Verdict (clean | truncation_detected | high_amplification | idle)
    GW-->>UI: 200 Probe result + samples for Canvas chart
```

### 3.4 Safe File Remediation and Verified Rollback

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant GW as HTTP Gateway
    participant Rem as Remediation Engine
    participant FS as Filesystem / Quarantine
    participant DB as SQLite + Audit Chain

    Admin->>GW: POST /api/v1/remediate {kind, paths, dry_run: true}
    GW->>Rem: Resolve symlinks, check root, pattern, mtime > 60 s, PID dead
    Rem->>DB: Append audit_log (outcome=dry_run)
    Rem-->>Admin: Preview plan (bytes, eligibility, no files moved)

    Admin->>GW: POST /api/v1/remediate {kind, paths, dry_run: false, compress: true}
    GW->>Rem: Re-validate all interlocks
    Rem->>FS: Stream SHA-256 + write gzip archive to quarantine_dir
    Rem->>FS: Verify archive exists, then unlink original
    Rem->>DB: Insert quarantine_items + append audit_log (outcome=ok)
    Rem-->>Admin: Receipt (item_id, sha256_hex, archive_bytes)

    opt Rollback
        Admin->>GW: POST /api/v1/quarantine/{item_id}/restore {dry_run: false}
        Rem->>FS: Decompress to temp, verify SHA-256 == receipt, move to original_path
        Rem->>DB: Update status=restored + append audit_log
        Rem-->>Admin: {ok: true, sha256_verified: true}
    end
```

### 3.5 Safe Service Cycling with Pre-Flight Interlocks

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant GW as HTTP Gateway
    participant Cyc as Cycle Engine
    participant OS as POSIX Process Table
    participant DB as Audit Chain

    Admin->>GW: POST /api/v1/cycle/preflight {pids}
    GW->>Cyc: Forward verified admin request
    Cyc->>OS: Check alive, UID, PID > 1, not self/parent, not protected name
    Cyc->>Cyc: Check hot task logs (< 60 s), active WAL, cooldown window
    Cyc-->>Admin: Per-PID plan (eligible, busy, busy_reasons, blocked_reason)

    Admin->>GW: POST /api/v1/cycle/execute {pids, dry_run: false, force_if_busy}
    GW->>Cyc: Forward verified admin request
    alt Blocked by interlock or busy without force
        Cyc->>DB: Append audit_log (outcome=denied)
        Cyc-->>Admin: Refused with plain reason
    else Eligible
        Cyc->>OS: Send graceful SIGTERM (never automatic SIGKILL)
        Cyc->>DB: Append audit_log (outcome=ok)
        Cyc-->>Admin: Result + audit_seq
    end
```

### 3.6 SSE Live Stream, Reconnect, and Tab Hydration

```mermaid
sequenceDiagram
    autonumber
    participant UI as Vanilla TS UI
    participant Store as Client State
    participant GW as HTTP Gateway

    UI->>GW: GET /api/v1/snapshot
    GW-->>UI: 200 Initial Snapshot
    UI->>Store: Save latestSnapshot; render active view
    UI->>GW: GET /api/v1/stream (EventSource)
    loop Connected
        GW-->>UI: event: snapshot / alert / heartbeat (15 s)
        UI->>Store: Update latestSnapshot + sparkline buffers
        UI->>UI: Update active view inside try/catch (skip 0x0 canvas)
    end
    Note over UI,GW: Network drop or server restart
    UI->>UI: Show "Reconnecting" badge; exponential backoff
    UI->>GW: GET /api/v1/auth/status (re-verify session) + reopen /api/v1/stream
    Note over UI: User presses key 2..9 to switch tab
    UI->>Store: Immediately hydrate newly visible view from latestSnapshot
```

## 4. Guardrail State Machine and Interlock Pipeline

![Six-gate safety interlock pipeline](assets/guardrail-interlocks.svg)

```mermaid
stateDiagram-v2
    [*] --> Observe: Default startup
    Observe --> DryRun: Admin updates guard_mode
    DryRun --> Observe: Admin updates guard_mode
    Observe --> Protect: Admin confirms modal
    DryRun --> Protect: Admin confirms modal
    Protect --> Observe: Admin updates guard_mode

    state Protect {
        [*] --> Normal
        Normal --> Sustaining: Metric crosses threshold
        Sustaining --> Normal: Metric drops before sustain_sec
        Sustaining --> Acting: Held >= sustain_sec and cooldown clear
        Acting --> Cooldown: Execute allowed action + audit receipt
        Cooldown --> Normal: cooldown_sec elapsed
    }
```

## 5. Why Hardware Stress Happens

![Hardware stress pathways and built-in detectors](assets/endurance-anatomy.svg)

![Analytical comparison of O_TRUNC vs O_APPEND and SQLite page sizes](assets/write-amplification.svg)
