"""Command-line interface for Antigravity Guard Python edition (agy-guard-py).

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import signal
import ssl
import sys
import threading
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .auth import AuthManager, RateLimiter
from .collector import TelemetryCollector
from .config import (
    DEFAULT_API_BURST,
    DEFAULT_API_RATE_PER_MIN,
    DEFAULT_FLUSH_INTERVAL_SEC,
    DEFAULT_HOST,
    DEFAULT_LOGIN_BURST,
    DEFAULT_LOGIN_RATE_PER_MIN,
    DEFAULT_PORT,
    DEFAULT_RATED_TBW,
    DEFAULT_SAMPLE_INTERVAL_SEC,
    EDITION,
    GIB,
    MIB,
    SCHEMA_VERSION,
    VERSION,
    ConfigError,
    default_db_path,
    default_gemini_roots,
    default_quarantine_dir,
    default_settings,
    default_workspace_roots,
    resolve_admin_token,
    resolve_viewer_token,
    validate_bind_config,
)
from .exporter import build_export, run_doctor
from .guardrails import remediate_paths
from .scanner import (
    AntigravityScanner,
    apply_workspace_exclusions,
    audit_workspace,
    probe_task_log,
    summarize_report,
)
from .server import GuardService, create_app
from .store import GuardStore, run_storage_benchmark


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=False, allow_nan=False))


def _split_csv_args(values: Sequence[str]) -> list[str]:
    out: list[str] = []
    for raw in values:
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned:
                out.append(cleaned)
    return out


def _strip_host_brackets(host: str) -> str:
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return cleaned[1:-1]
    return cleaned


def _format_url_host(bind_host: str, *, map_unspecified: bool) -> str:
    try:
        addr = ipaddress.ip_address(bind_host)
    except ValueError:
        return bind_host
    if map_unspecified and addr.is_unspecified:
        return "[::1]" if addr.version == 6 else "127.0.0.1"
    return f"[{bind_host}]" if addr.version == 6 else bind_host


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for all 12 contract subcommands."""
    parser = argparse.ArgumentParser(
        prog="agy-guard-py",
        description="Local-first SSD wear, memory, process, and Antigravity forensic monitor.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"agy-guard {VERSION} (python)")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. serve
    p_serve = sub.add_parser("serve", help="Start the local HTTP, SSE, and web UI server.")
    p_serve.add_argument("--host", default=DEFAULT_HOST)
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    db_grp = p_serve.add_mutually_exclusive_group()
    db_grp.add_argument("--db", default=None, help="SQLite database path.")
    db_grp.add_argument("--memory", action="store_true", help="Run strictly in RAM with zero DB writes.")
    p_serve.add_argument("--web-dir", default=None)
    p_serve.add_argument("--token-file", default=None)
    p_serve.add_argument("--viewer-token-file", default=None)
    p_serve.add_argument("--require-token", action="store_true")
    p_serve.add_argument("--tls-cert", default=None)
    p_serve.add_argument("--tls-key", default=None)
    p_serve.add_argument("--allow-remote", action="store_true")
    p_serve.add_argument("--allow-insecure-remote", action="store_true")
    p_serve.add_argument("--allowed-hosts", action="extend", nargs="+", default=[])
    p_serve.add_argument("--allowed-origins", action="extend", nargs="+", default=[])
    p_serve.add_argument("--sample-interval", type=int, default=DEFAULT_SAMPLE_INTERVAL_SEC)
    p_serve.add_argument("--flush-interval", type=int, default=DEFAULT_FLUSH_INTERVAL_SEC)
    p_serve.add_argument("--gemini-root", action="extend", nargs="+", default=None)
    p_serve.add_argument("--workspace-root", action="extend", nargs="+", default=None)
    p_serve.add_argument("--rate-limit", type=int, default=None)
    p_serve.add_argument("--login-rate-limit", type=int, default=None)
    p_serve.add_argument("--open", action="store_true", dest="open_browser")
    p_serve.add_argument("--no-initial-scan", action="store_true")

    # 2. check
    p_check = sub.add_parser("check", help="Run a one-shot health check (exit 0/1/2).")
    p_check.add_argument("--json", action="store_true", dest="as_json")
    p_check.add_argument("--gemini-root", action="extend", nargs="+", default=None)
    p_check.add_argument("--rated-tbw", type=int, default=DEFAULT_RATED_TBW)

    # 3. smart
    p_smart = sub.add_parser("smart", help="Read live NVMe SMART and endurance telemetry.")
    p_smart.add_argument("--json", action="store_true", dest="as_json")
    p_smart.add_argument("--rated-tbw", type=int, default=DEFAULT_RATED_TBW)

    # 4. scan
    p_scan = sub.add_parser("scan", help="Run a read-only Antigravity forensic scan.")
    p_scan.add_argument("--json", action="store_true", dest="as_json")
    p_scan.add_argument("--gemini-root", action="extend", nargs="+", default=None)
    p_scan.add_argument("--deep", action="store_true")

    # 5. probe-log
    p_probe = sub.add_parser("probe-log", help="Probe a task log for O_TRUNC full-file rewrites.")
    p_probe.add_argument("path")
    p_probe.add_argument("--duration-ms", type=int, default=3000)
    p_probe.add_argument("--interval-ms", type=int, default=20)
    p_probe.add_argument("--gemini-root", action="extend", nargs="+", default=None)
    p_probe.add_argument("--json", action="store_true", dest="as_json")

    # 6. audit-workspace
    p_ws = sub.add_parser("audit-workspace", help="Audit a workspace for missing watcher exclusions.")
    p_ws.add_argument("path")
    p_ws.add_argument("--json", action="store_true", dest="as_json")
    p_ws.add_argument("--apply", choices=["antigravityignore", "geminiignore", "vscode_settings"], default=None)
    p_ws.add_argument("--db", default=None, help="SQLite database path for recording backups on --apply.")

    # 7. doctor
    p_doc = sub.add_parser("doctor", help="Check runtime environment, sensors, and database health.")
    p_doc.add_argument("--json", action="store_true", dest="as_json")
    p_doc.add_argument("--db", default=None)
    p_doc.add_argument("--gemini-root", action="extend", nargs="+", default=None)

    # 8. remediate
    p_rem = sub.add_parser("remediate", help="Dry-run or quarantine inactive logs or stale descriptors.")
    p_rem.add_argument(
        "--kind",
        required=True,
        choices=["quarantine_task_log", "quarantine_stale_daemon", "quarantine_crash_log"],
    )
    p_rem.add_argument("--path", action="append", required=True, dest="paths")
    p_rem.add_argument("--apply", action="store_true")
    p_rem.add_argument("--no-compress", action="store_true")
    p_rem.add_argument("--db", default=None)
    p_rem.add_argument("--gemini-root", action="extend", nargs="+", default=None)
    p_rem.add_argument("--json", action="store_true", dest="as_json")

    # 9. export
    p_exp = sub.add_parser("export", help="Export a redacted diagnostic report.")
    p_exp.add_argument("--format", choices=["json", "csv", "markdown"], default="json", dest="fmt")
    p_exp.add_argument("--no-redact", action="store_true")
    p_exp.add_argument("--out", default=None)
    p_exp.add_argument("--db", default=None)

    # 10. db
    p_db = sub.add_parser("db", help="Inspect or maintain the SQLite database.")
    p_db.add_argument("action", choices=["stats", "verify-audit", "compact", "integrity", "migrate"])
    p_db.add_argument("--db", default=None)
    p_db.add_argument("--json", action="store_true", dest="as_json")

    # 11. bench-storage
    p_bench = sub.add_parser("bench-storage", help="Benchmark persistence write amplification in a temp dir.")
    p_bench.add_argument("--samples", type=int, default=300)
    p_bench.add_argument("--json", action="store_true", dest="as_json")

    # 12. version
    p_ver = sub.add_parser("version", help="Print version and edition.")
    p_ver.add_argument("--json", action="store_true", dest="as_json")

    return parser


def _cmd_serve(args: argparse.Namespace) -> int:
    bind_host = _strip_host_brackets(args.host)
    try:
        if not (0 <= args.port <= 65535):
            raise ConfigError("--port must be between 0 and 65535.")
        if not (1 <= args.sample_interval <= 60):
            raise ConfigError("--sample-interval must be between 1 and 60.")
        if not (10 <= args.flush_interval <= 86400):
            raise ConfigError("--flush-interval must be between 10 and 86400.")
        if args.rate_limit is not None and args.rate_limit < 1:
            raise ConfigError("--rate-limit must be at least 1.")
        if args.login_rate_limit is not None and args.login_rate_limit < 1:
            raise ConfigError("--login-rate-limit must be at least 1.")
        validate_bind_config(
            bind_host,
            allow_remote=args.allow_remote,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
            allow_insecure_remote=args.allow_insecure_remote,
        )
        admin_token, token_src, warns = resolve_admin_token(
            token_file=args.token_file, require_token=args.require_token
        )
        viewer_token, v_warns = resolve_viewer_token(viewer_token_file=args.viewer_token_file)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    for msg in (*warns, *v_warns):
        print(msg, file=sys.stderr)

    tls_enabled = bool(args.tls_cert and args.tls_key)
    db_path = None if args.memory else (args.db or default_db_path())
    api_rpm = (
        args.rate_limit
        if args.rate_limit is not None
        else _env_int("AGY_GUARD_RATE_LIMIT", DEFAULT_API_RATE_PER_MIN)
    )
    login_rpm = (
        args.login_rate_limit
        if args.login_rate_limit is not None
        else _env_int("AGY_GUARD_LOGIN_RATE_LIMIT", DEFAULT_LOGIN_RATE_PER_MIN)
    )
    api_burst = (
        (api_rpm if api_rpm < DEFAULT_API_BURST else max(DEFAULT_API_BURST, api_rpm // 2))
        if (args.rate_limit is not None or os.environ.get("AGY_GUARD_RATE_LIMIT"))
        else DEFAULT_API_BURST
    )
    login_burst = (
        (login_rpm if login_rpm < DEFAULT_LOGIN_BURST else max(DEFAULT_LOGIN_BURST, login_rpm // 2))
        if (args.login_rate_limit is not None or os.environ.get("AGY_GUARD_LOGIN_RATE_LIMIT"))
        else DEFAULT_LOGIN_BURST
    )

    q_dir = (
        os.path.join(os.path.dirname(os.path.realpath(os.path.expanduser(args.db))), "quarantine")
        if args.db
        else None
    )
    init_cfg = default_settings(
        gemini_roots=args.gemini_root,
        workspace_roots=args.workspace_root,
        quarantine_dir=q_dir,
        sample_interval_sec=args.sample_interval,
        flush_interval_sec=args.flush_interval,
        quota_cache_path=os.environ.get("AGY_GUARD_QUOTA_CACHE") or None,
    )
    allowed_hosts = _split_csv_args(args.allowed_hosts)
    allowed_origins = _split_csv_args(args.allowed_origins)

    store: GuardStore | None = None
    service: GuardService | None = None
    server: Any = None
    open_timer: threading.Timer | None = None
    prev_term: Any = None
    prev_int: Any = None
    signals_installed = False
    try:
        store = GuardStore(db_path=db_path, memory_only=args.memory)
        auth = AuthManager(
            admin_token=admin_token,
            viewer_token=viewer_token,
            token_source=token_src,
            tls_enabled=tls_enabled,
        )
        service = GuardService(
            store=store,
            auth=auth,
            initial_settings=init_cfg,
            web_dir=args.web_dir,
            bind_host=bind_host,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            api_limiter=RateLimiter(
                per_min=api_rpm,
                burst=api_burst,
                global_per_min=api_rpm * 5,
                global_burst=api_burst * 4,
            ),
            login_limiter=RateLimiter(
                per_min=login_rpm,
                burst=login_burst,
                global_per_min=login_rpm * 4,
                global_burst=login_burst * 4,
            ),
        )
        server = create_app(
            host=bind_host,
            port=args.port,
            service=service,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
        )
        bound_port = server.server_address[1]
        scheme = "https" if tls_enabled else "http"
        listen_url = f"{scheme}://{_format_url_host(bind_host, map_unspecified=False)}:{bound_port}"
        open_url = f"{scheme}://{_format_url_host(bind_host, map_unspecified=True)}:{bound_port}"
        print(f"Antigravity Guard v{VERSION} ({EDITION}) listening on {listen_url}", file=sys.stderr)
        if token_src == "ephemeral":
            print(f"Ephemeral admin token (shown once): {admin_token}", file=sys.stderr)

        def _on_stop_signal(_signum: int, _frame: Any) -> None:
            threading.Thread(target=server.shutdown, daemon=True).start()

        prev_term = signal.signal(signal.SIGTERM, _on_stop_signal)
        prev_int = signal.signal(signal.SIGINT, _on_stop_signal)
        signals_installed = True
        service.start(run_initial_scan=not args.no_initial_scan, start_sampler=True)
        if args.open_browser:
            open_timer = threading.Timer(0.15, webbrowser.open, args=(open_url,))
            open_timer.daemon = True
            open_timer.start()
        try:
            server.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            pass
    except (OSError, ssl.SSLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        if open_timer is not None:
            open_timer.cancel()
        if signals_installed:
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
        if server is not None:
            server.server_close()
        try:
            if service is not None:
                service.stop()
        finally:
            if store is not None:
                store.close()
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    roots = args.gemini_root or default_gemini_roots()
    collector = TelemetryCollector()
    scanner = AntigravityScanner()
    # First collect processes so daemon check sees live PIDs/versions.
    _s0, _procs, _d0 = collector.collect(settings={"rated_tbw": args.rated_tbw})
    report = scanner.scan(roots, processes_by_pid=collector.get_processes_by_pid())
    snap, _procs2, _d1 = collector.collect(
        agy_summary=summarize_report(report),
        settings={"rated_tbw": args.rated_tbw},
        severe_wal_churn=scanner.severe_wal_churn,
    )
    health = snap["health"]
    if args.as_json:
        _print_json(snap)
    else:
        print(f"Health: {health['score']}/100 ({health['grade']})")
        for fac in health["factors"]:
            print(f"  [{fac['severity']}] -{fac['penalty']} {fac['label']}: {fac['detail']}")
    grade = health["grade"]
    if grade == "healthy":
        return 0
    if grade == "watch":
        return 1
    return 2


def _cmd_smart(args: argparse.Namespace) -> int:
    collector = TelemetryCollector()
    snap, _p, _d = collector.collect(include_processes=False, settings={"rated_tbw": args.rated_tbw})
    ssd = snap["ssd"]
    if args.as_json:
        _print_json(ssd)
    else:
        sm = ssd["smart"]
        end = ssd["endurance"]
        print(f"Device: {ssd['device_id']} ({ssd['model_name'] or 'Unknown'}) serial={ssd['serial_masked']}")
        print(f"SMART available: {ssd['available']} ({ssd['source_kind']}) status={ssd['smart_status']}")
        if ssd["available"]:
            print(
                f"Wear: {sm['percentage_used']}%  Temp: {sm['temperature_c']} C  "
                f"Spare: {sm['available_spare_pct']}%  Written: {end['tbw_written']} TB  "
                f"Media errors: {sm['media_errors']}"
            )
        else:
            print(f"Reason: {ssd['unavailable_reason']}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    roots = args.gemini_root or default_gemini_roots()
    collector = TelemetryCollector()
    collector.collect()
    scanner = AntigravityScanner()
    report = scanner.scan(
        roots,
        processes_by_pid=collector.get_processes_by_pid(),
        include_deep_sizes=args.deep,
    )
    if args.as_json:
        _print_json(report)
    else:
        s = summarize_report(report)
        print(f"Scan {report['scan_id']} finished in {report['duration_ms']} ms")
        print(f"  Profiles: {len(report['profiles'])} ({s['total_profile_bytes'] / GIB:.2f} GiB)")
        print(f"  Daemons: {s['live_daemon_count']} live, {s['vulnerable_live_daemon_count']} vulnerable, {s['stale_daemon_count']} stale")
        print(f"  Task logs: {s['task_log_count']} ({s['task_log_bytes'] / MIB:.1f} MiB, {s['oversized_log_count']} oversized)")
        print(f"  SQLite DBs: {s['sqlite_db_count']} ({s['sqlite_total_bytes'] / MIB:.1f} MiB, {s['sqlite_32k_count']} with 32 KiB pages)")
    return 0


def _cmd_probe_log(args: argparse.Namespace) -> int:
    roots = args.gemini_root or default_gemini_roots()
    try:
        res = probe_task_log(args.path, roots, duration_ms=args.duration_ms, interval_ms=args.interval_ms)
    except (ValueError, PermissionError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        _print_json(res)
    else:
        print(f"Verdict: {res['verdict']} ({res['sample_count']} samples) — {res['summary']}")
    return 0


def _cmd_audit_workspace(args: argparse.Namespace) -> int:
    ws_roots = [*default_workspace_roots(), os.path.realpath(os.path.expanduser(args.path))]
    try:
        if args.apply:
            db_path = args.db or default_db_path()
            q_dir = (
                os.path.join(os.path.dirname(os.path.realpath(os.path.expanduser(args.db))), "quarantine")
                if args.db
                else default_quarantine_dir()
            )
            store = GuardStore(db_path=db_path)
            try:
                res = apply_workspace_exclusions(
                    args.path,
                    args.apply,
                    ws_roots,
                    store=store,
                    quarantine_dir=q_dir,
                    dry_run=False,
                    actor="cli",
                )
            finally:
                store.close()
        else:
            res = audit_workspace(args.path, ws_roots)
    except (ValueError, PermissionError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        _print_json(res)
    elif args.apply:
        print(res["message"])
    else:
        print(f"Workspace: {res['path']} (risk: {res['risk_level']})")
        print(f"  Unignored heavy dirs: {len(res['unignored_dirs'])}")
        print(f"  Large single-line files: {len(res['large_single_line_files'])}")
        print(f"  Missing patterns: {len(res['missing_patterns'])}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    roots = args.gemini_root or default_gemini_roots()
    db_path = args.db or default_db_path()
    store: GuardStore | None = None
    if os.path.isfile(os.path.expanduser(db_path)):
        store = GuardStore(db_path=db_path)
    try:
        res = run_doctor(
            db_path=db_path,
            gemini_roots=roots,
            collector=TelemetryCollector(),
            scanner=AntigravityScanner(),
            store=store,
        )
    finally:
        if store is not None:
            store.close()
    if args.as_json:
        _print_json(res)
    else:
        for chk in res["checks"]:
            print(f"[{chk['status'].upper()}] {chk['label']}: {chk['detail']}")
    return 0 if res["ok"] else 1


def _cmd_remediate(args: argparse.Namespace) -> int:
    roots = args.gemini_root or default_gemini_roots()
    db_path = args.db or default_db_path()
    store = GuardStore(db_path=db_path, memory_only=(not args.apply and args.db is None))
    q_dir = (
        os.path.join(os.path.dirname(os.path.realpath(os.path.expanduser(args.db))), "quarantine")
        if args.db
        else default_quarantine_dir()
    )
    try:
        res = remediate_paths(
            args.kind,
            args.paths,
            store=store,
            gemini_roots=roots,
            quarantine_dir=q_dir,
            compress=not args.no_compress,
            dry_run=not args.apply,
            actor="cli",
        )
    finally:
        store.close()
    if args.as_json:
        _print_json(res)
    else:
        for item in res["results"]:
            print(f"[{item['outcome']}] {item['path']}: {item['message']}")
    return 0 if all(r["ok"] for r in res["results"]) else 1


def _cmd_export(args: argparse.Namespace) -> int:
    collector = TelemetryCollector()
    scanner = AntigravityScanner()
    db_path = args.db or default_db_path()
    use_mem = not os.path.isfile(os.path.expanduser(db_path))
    store = GuardStore(db_path=None if use_mem else db_path, memory_only=use_mem)
    try:
        collector.collect()
        report = scanner.scan(
            default_gemini_roots(),
            processes_by_pid=collector.get_processes_by_pid(),
        )
        snap, _p, _d = collector.collect(
            agy_summary=summarize_report(report),
            severe_wal_churn=scanner.severe_wal_churn,
        )
        raw, _mime, _fname, sha_hex = build_export(
            args.fmt,
            snapshot=snap,
            agy_report=report,
            alerts=store.list_alerts(limit=500),
            audit_verify=store.verify_audit_chain(),
            storage_stats=store.get_storage_stats(),
            redact=not args.no_redact,
        )
    finally:
        store.close()
    if args.out:
        out_path = Path(args.out).expanduser()
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if args.no_redact:
                fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(raw)
                os.chmod(out_path, 0o600)
            else:
                out_path.write_bytes(raw)
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote {len(raw)} bytes to {out_path} (sha256={sha_hex})", file=sys.stderr)
    else:
        sys.stdout.write(raw.decode("utf-8"))
    return 0


def _cmd_db(args: argparse.Namespace) -> int:
    db_path = args.db or default_db_path()
    if args.action != "migrate" and not Path(db_path).expanduser().is_file():
        print(f"Error: database file does not exist: {db_path}", file=sys.stderr)
        return 2
    store = GuardStore(db_path=db_path)
    try:
        if args.action == "stats":
            res: dict[str, Any] = store.get_storage_stats()
            rc = 0
        elif args.action == "verify-audit":
            res = store.verify_audit_chain()
            rc = 0 if res["valid"] else 1
        elif args.action == "compact":
            res = store.compact()
            rc = 0
        elif args.action == "integrity":
            res = store.integrity_check()
            rc = 0 if res["ok"] else 1
        else:  # migrate
            stats = store.get_storage_stats()
            res = {"ok": True, "db_path": store.db_path, "schema_version": stats["schema_version"]}
            rc = 0
    finally:
        store.close()
    if args.as_json:
        _print_json(res)
    else:
        for key, val in res.items():
            print(f"{key}: {val}")
    return rc


def _cmd_bench_storage(args: argparse.Namespace) -> int:
    res = run_storage_benchmark(sample_count=args.samples, flush_batch_size=min(60, max(1, args.samples)))
    if args.as_json:
        _print_json(res)
    else:
        print(f"Storage benchmark ({res['sample_count']} samples, batch {res['flush_batch_size']}):")
        for m in res["modes"]:
            print(
                f"  {m['mode']}: {m['bytes_written_est']} bytes written "
                f"({m['bytes_per_sample']} B/sample, {m['amp_vs_coalesced']}x vs coalesced, {m['elapsed_ms']} ms)"
            )
    return 0


def _cmd_version(args: argparse.Namespace) -> int:
    info = {"name": "agy-guard", "version": VERSION, "edition": EDITION, "schema_version": SCHEMA_VERSION}
    if args.as_json:
        _print_json(info)
    else:
        print(f"agy-guard-py {VERSION} ({EDITION})")
    return 0


_DISPATCH = {
    "serve": _cmd_serve,
    "check": _cmd_check,
    "smart": _cmd_smart,
    "scan": _cmd_scan,
    "probe-log": _cmd_probe_log,
    "audit-workspace": _cmd_audit_workspace,
    "doctor": _cmd_doctor,
    "remediate": _cmd_remediate,
    "export": _cmd_export,
    "db": _cmd_db,
    "bench-storage": _cmd_bench_storage,
    "version": _cmd_version,
}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return _DISPATCH[args.command](args)
