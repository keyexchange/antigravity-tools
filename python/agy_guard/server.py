"""Hardened stdlib HTTP/1.1, SSE, OpenMetrics, and static-asset server for agy-guard-py.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .auth import (
    AuthContext,
    AuthManager,
    RateLimiter,
    check_origin,
    constant_time_eq,
    is_allowed_host,
)
from .collector import TelemetryCollector, format_openmetrics
from .config import (
    ALLOWED_GUARD_MODES,
    ALLOWED_STORAGE_ACTIONS,
    DEFAULT_API_BURST,
    DEFAULT_API_RATE_PER_MIN,
    DEFAULT_GLOBAL_BURST,
    DEFAULT_GLOBAL_RATE_PER_MIN,
    DEFAULT_HOST,
    DEFAULT_LOGIN_BURST,
    DEFAULT_LOGIN_RATE_PER_MIN,
    DEFAULT_PORT,
    EDITION,
    MAX_BODY_BYTES,
    VERSION,
    default_settings,
    default_web_dir,
    load_advisories,
    now_ms,
    resolve_within_roots,
    validate_settings_patch,
)
from .exporter import build_export
from .guardrails import (
    CycleManager,
    PolicyEvaluator,
    default_run_updater,
    execute_process_action,
    remediate_paths,
    restore_quarantine_item,
    update_component,
)
from .parsers import compute_ramdisk_advice
from .scanner import (
    AntigravityScanner,
    apply_workspace_exclusions,
    audit_workspace,
    probe_task_log,
    summarize_report,
)
from .store import GuardStore, run_storage_benchmark

LOGGER = logging.getLogger("agy_guard.server")

ALLOW_HEADER = "GET, HEAD, POST, OPTIONS"
ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "POST", "OPTIONS"})

CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", CSP_HEADER),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)

STATIC_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".map": "application/json; charset=utf-8",
}

_PROC_DETAIL_RE = re.compile(r"^/api/v1/processes/(\d+)$")
_PROC_ACTION_RE = re.compile(r"^/api/v1/processes/(\d+)/action$")
_QUARANTINE_RESTORE_RE = re.compile(r"^/api/v1/quarantine/([^/]+)/restore$")
_ALERT_STATE_RE = re.compile(r"^/api/v1/alerts/([^/]+)/state$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_SSE_STOP = object()
_MAX_SSE_SUBSCRIBERS = 64
_HTTP_BENCH_SAMPLES = 120


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not allowed: {token}.")


def _opt_bool(body: Mapping[str, Any], key: str, default: bool) -> bool:
    raw = body.get(key, default)
    if not isinstance(raw, bool):
        raise ValueError(f"{key} must be a boolean.")
    return raw


def _opt_reason(body: Mapping[str, Any]) -> str:
    raw = body.get("reason", "")
    if not isinstance(raw, str) or len(raw) > 500:
        raise ValueError("reason must be a string up to 500 characters.")
    return raw


def _req_str(body: Mapping[str, Any], key: str, *, max_len: int = 4096) -> str:
    raw = body.get(key)
    if not isinstance(raw, str) or not (1 <= len(raw) <= max_len):
        raise ValueError(f"{key} must be a non-empty string.")
    return raw


def _enqueue_drop_oldest(q: queue.Queue[Any], item: Any) -> None:
    try:
        q.put_nowait(item)
    except queue.Full:
        try:
            q.get_nowait()
            q.put_nowait(item)
        except (queue.Empty, queue.Full):
            pass


def _parse_bool_param(raw: str | None, default: bool) -> bool:
    if raw is None or raw == "":
        return default
    low = raw.strip().lower()
    if low in {"1", "true", "yes"}:
        return True
    if low in {"0", "false", "no"}:
        return False
    raise ValueError("Boolean query parameter must be true or false.")


def _parse_int_param(raw: str | None, default: int, *, min_val: int, max_val: int, name: str) -> int:
    if raw is None or raw == "":
        return default
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if parsed < min_val or parsed > max_val:
        raise ValueError(f"{name} must be between {min_val} and {max_val}.")
    return parsed


def _validate_pids_list(raw: Any) -> list[int]:
    if not isinstance(raw, list) or not (1 <= len(raw) <= 64):
        raise ValueError("pids must be a list of 1 to 64 positive integers.")
    out: list[int] = []
    for item in raw:
        if isinstance(item, bool) or not isinstance(item, int) or item < 1:
            raise ValueError("Each PID must be a positive integer.")
        out.append(item)
    return out


class GuardService:
    """Application coordinator owning telemetry, persistence, scanning, and SSE fan-out."""

    def __init__(
        self,
        *,
        store: GuardStore,
        auth: AuthManager,
        collector: TelemetryCollector | None = None,
        scanner: AntigravityScanner | None = None,
        evaluator: PolicyEvaluator | None = None,
        cycle_manager: CycleManager | None = None,
        initial_settings: Mapping[str, Any] | None = None,
        web_dir: str | Path | None = None,
        bind_host: str = DEFAULT_HOST,
        allowed_hosts: Sequence[str] = (),
        allowed_origins: Sequence[str] = (),
        api_limiter: RateLimiter | None = None,
        login_limiter: RateLimiter | None = None,
        sse_heartbeat_sec: float = 15.0,
        kill_fn: Callable[[int, int], None] = os.kill,
        setpriority_fn: Callable[[int, int, int], None] = os.setpriority,
        getpriority_fn: Callable[[int, int], int] = os.getpriority,
        pid_alive_fn: Callable[[int], bool] | None = None,
        updater_run_fn: Callable[..., tuple[int | None, str, bool]] = default_run_updater,
        home_dir: str | None = None,
    ) -> None:
        self.store = store
        self.auth = auth
        self.collector = collector if collector is not None else TelemetryCollector()
        self.scanner = scanner if scanner is not None else AntigravityScanner()
        self.kill_fn = kill_fn
        self.setpriority_fn = setpriority_fn
        self.getpriority_fn = getpriority_fn
        self.pid_alive_fn = pid_alive_fn
        self.updater_run_fn = updater_run_fn
        self.home_dir = home_dir
        self.evaluator = (
            evaluator
            if evaluator is not None
            else PolicyEvaluator(
                kill_fn=kill_fn, setpriority_fn=setpriority_fn, getpriority_fn=getpriority_fn
            )
        )
        self.cycle_manager = (
            cycle_manager if cycle_manager is not None else CycleManager(kill_fn=kill_fn)
        )

        defaults = dict(initial_settings) if initial_settings is not None else default_settings()
        self._settings_lock = threading.RLock()
        self._settings = self.store.load_settings(defaults)
        self._rated_tbw_source = (
            "user_configured"
            if self._settings["rated_tbw"] != defaults["rated_tbw"]
            else "nominal_reference"
        )
        self.store.set_budget_bytes(int(self._settings["daily_write_budget_bytes"]))

        self.web_dir = os.path.realpath(str(web_dir if web_dir is not None else default_web_dir()))
        self.bind_host = bind_host
        self.allowed_hosts = tuple(allowed_hosts)
        self.allowed_origins = tuple(allowed_origins)
        self.api_limiter = api_limiter or RateLimiter(
            per_min=DEFAULT_API_RATE_PER_MIN,
            burst=DEFAULT_API_BURST,
            global_per_min=DEFAULT_GLOBAL_RATE_PER_MIN,
            global_burst=DEFAULT_GLOBAL_BURST,
        )
        self.login_limiter = login_limiter or RateLimiter(
            per_min=DEFAULT_LOGIN_RATE_PER_MIN,
            burst=DEFAULT_LOGIN_BURST,
            global_per_min=max(DEFAULT_LOGIN_RATE_PER_MIN * 4, 40),
            global_burst=max(DEFAULT_LOGIN_BURST * 4, 20),
        )
        self.sse_heartbeat_sec = max(0.05, float(sse_heartbeat_sec))
        self.advisories_doc = load_advisories()
        self.started_mono = time.monotonic()

        self._stop_event = threading.Event()
        self._sampler_thread: threading.Thread | None = None
        self._scan_thread: threading.Thread | None = None
        self._sample_lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._update_lock = threading.Lock()
        self._sse_lock = threading.Lock()
        self._subscribers: list[queue.Queue[Any]] = []

    def get_settings(self) -> dict[str, Any]:
        with self._settings_lock:
            return json.loads(json.dumps(self._settings))

    def update_settings(self, patch: Mapping[str, Any], *, actor: str = "admin") -> dict[str, Any]:
        validated = validate_settings_patch(patch, home_dir=self.home_dir)
        with self._settings_lock:
            changed = self.store.save_settings(validated)
            self._settings.update(validated)
            if "rated_tbw" in validated:
                self._rated_tbw_source = "user_configured"
            current = json.loads(json.dumps(self._settings))
        if changed:
            self.store.append_audit(
                actor=actor,
                action="settings.update",
                target="settings",
                outcome="ok",
                detail={"changed_keys": sorted(changed)},
            )
        return current

    def subscribe_sse(self) -> queue.Queue[Any] | None:
        with self._sse_lock:
            if self._stop_event.is_set() or len(self._subscribers) >= _MAX_SSE_SUBSCRIBERS:
                return None
            q: queue.Queue[Any] = queue.Queue(maxsize=16)
            self._subscribers.append(q)
            return q

    def unsubscribe_sse(self, q: queue.Queue[Any]) -> None:
        with self._sse_lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def broadcast_sse(self, event_name: str, payload: Mapping[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":"), allow_nan=False)
        frame = f"event: {event_name}\ndata: {encoded}\n\n".encode()
        with self._sse_lock:
            targets = list(self._subscribers)
        for q in targets:
            _enqueue_drop_oldest(q, frame)

    def sample_once(self) -> dict[str, Any]:
        """Collect one live sample, persist to RAM ring/rollups, evaluate policies, and broadcast."""
        with self._sample_lock:
            return self._sample_once_locked()

    def _sample_once_locked(self) -> dict[str, Any]:
        with self._settings_lock:
            cfg = json.loads(json.dumps(self._settings))
            tbw_source = self._rated_tbw_source
        policies = self.store.list_policies()
        wr_pol = next((p for p in policies if p["rule_id"] == "ssd_write_rate_mibs"), None)
        warn_mibs = float(wr_pol["warn_threshold"]) if wr_pol else 50.0
        crit_mibs = float(wr_pol["crit_threshold"]) if wr_pol else 200.0
        self_io = self.collector.read_self_io()
        flush_sec = int(cfg["flush_interval_sec"])

        snap, procs, deltas = self.collector.collect(
            agy_summary=self.scanner.get_summary(),
            self_budget=self.store.get_self_budget(self_io=self_io, flush_interval_sec=flush_sec),
            alerts_summary=self.store.alerts_summary(),
            settings=cfg,
            rated_tbw_source=tbw_source,
            write_warn_mibs=warn_mibs,
            write_crit_mibs=crit_mibs,
            severe_wal_churn=self.scanner.severe_wal_churn,
        )
        self.store.record_sample(snap, deltas)

        new_alerts = self.evaluator.evaluate(
            snapshot=snap,
            processes=procs,
            policies=policies,
            settings=cfg,
            store=self.store,
            agy_report=self.scanner.get_latest_report(),
        )
        alerts_sum = self.store.alerts_summary() if new_alerts else snap["alerts_summary"]

        if self.store.should_flush(flush_sec, ts_ms=snap["captured_at_ms"]):
            self.store.flush(
                self_io=self.collector.read_self_io(),
                ts_ms=snap["captured_at_ms"],
                retention_1m_days=int(cfg["retention_1m_days"]),
                retention_1h_days=int(cfg["retention_1h_days"]),
                retention_1d_days=int(cfg["retention_1d_days"]),
            )
        updated_budget = self.store.get_self_budget(
            self_io=self.collector.read_self_io(), flush_interval_sec=flush_sec
        )
        updated_snap = {**snap, "alerts_summary": alerts_sum, "self_budget": updated_budget}
        self.collector.set_latest_snapshot(updated_snap)

        self.broadcast_sse("snapshot", updated_snap)
        for alert in new_alerts:
            self.broadcast_sse("alert", alert)
        return updated_snap

    def ensure_snapshot(self) -> dict[str, Any]:
        snap = self.collector.get_latest_snapshot()
        if snap is not None:
            return snap
        with self._sample_lock:
            snap = self.collector.get_latest_snapshot()
            if snap is None:
                return self._sample_once_locked()
            return snap

    def run_scan(self, *, include_deep_sizes: bool = False) -> dict[str, Any]:
        if self.collector.get_latest_snapshot() is None:
            self.ensure_snapshot()
        cfg = self.get_settings()
        with self._scan_lock:
            report = self.scanner.scan(
                cfg["gemini_roots"],
                processes_by_pid=self.collector.get_processes_by_pid(),
                include_deep_sizes=include_deep_sizes,
                quota_cache_path=cfg.get("quota_cache_path"),
            )
            self.store.record_scan_run(
                scan_id=report["scan_id"],
                started_at_ms=report["started_at_ms"],
                finished_at_ms=report["finished_at_ms"],
                duration_ms=report["duration_ms"],
                summary=summarize_report(report),
            )
            return report

    def _sampler_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.sample_once()
            except Exception:
                LOGGER.exception("Background telemetry sample failed")
            interval = max(0.1, float(self.get_settings()["sample_interval_sec"]))
            self._stop_event.wait(interval)

    def _initial_scan_worker(self) -> None:
        try:
            self.run_scan(include_deep_sizes=False)
        except Exception:
            LOGGER.exception("Initial background Antigravity scan failed")

    def start(self, *, run_initial_scan: bool = True, start_sampler: bool = True) -> None:
        if start_sampler and self._sampler_thread is None:
            self._sampler_thread = threading.Thread(
                target=self._sampler_loop, name="agy-guard-sampler", daemon=True
            )
            self._sampler_thread.start()
        if run_initial_scan and self._scan_thread is None:
            self._scan_thread = threading.Thread(
                target=self._initial_scan_worker, name="agy-guard-scan", daemon=True
            )
            self._scan_thread.start()

    @property
    def stopping(self) -> bool:
        return self._stop_event.is_set()

    def stop(self) -> None:
        self._stop_event.set()
        with self._sse_lock:
            for q in self._subscribers:
                _enqueue_drop_oldest(q, _SSE_STOP)
        if self._sampler_thread is not None:
            self._sampler_thread.join(timeout=3.0)
            self._sampler_thread = None
        if self._scan_thread is not None:
            self._scan_thread.join(timeout=3.0)
            self._scan_thread = None
        cfg = self.get_settings()
        self.store.close(
            self_io=self.collector.read_self_io(),
            retention_1m_days=int(cfg["retention_1m_days"]),
            retention_1h_days=int(cfg["retention_1h_days"]),
            retention_1d_days=int(cfg["retention_1d_days"]),
        )


class GuardHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server carrying a ``GuardService`` instance."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        service: GuardService,
    ) -> None:
        self.service = service
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler_cls)


class GuardRequestHandler(BaseHTTPRequestHandler):
    """Contract-compliant HTTP request handler with fail-closed security gates."""

    protocol_version = "HTTP/1.1"
    server_version = "agy-guard"
    sys_version = ""
    timeout = 15.0

    def setup(self) -> None:
        self._handshake_ok = True
        super().setup()
        if isinstance(self.connection, ssl.SSLSocket):
            try:
                self.connection.do_handshake()
            except (ssl.SSLError, OSError):
                self._handshake_ok = False
                self.close_connection = True

    def handle(self) -> None:
        if not self._handshake_ok:
            return
        super().handle()

    def send_response(self, code: int, message: str | None = None) -> None:
        """Send status line and Date header without emitting a Server header."""
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    @property
    def svc(self) -> GuardService:
        return self.server.service  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        # Never log query strings, headers, cookies, or tokens.
        raw_path = getattr(self, "path", "")
        clean_path = urlsplit(raw_path).path if raw_path else "-"
        cmd = getattr(self, "command", "-")
        LOGGER.debug("%s %s", cmd, clean_path)

    def _write_security_headers(
        self,
        *,
        no_store: bool,
        echo_origin: str | None = None,
        extra_headers: Sequence[tuple[str, str]] = (),
    ) -> None:
        for key, val in SECURITY_HEADERS:
            self.send_header(key, val)
        if self.svc.auth.tls_enabled:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        if echo_origin:
            self.send_header("Access-Control-Allow-Origin", echo_origin)
            self.send_header("Vary", "Origin")
        for key, val in extra_headers:
            self.send_header(key, val)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        no_store: bool = True,
        echo_origin: str | None = None,
        extra_headers: Sequence[tuple[str, str]] = (),
        head_only: bool = False,
        close_conn: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._write_security_headers(
            no_store=no_store, echo_origin=echo_origin, extra_headers=extra_headers
        )
        if close_conn:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        echo_origin: str | None = None,
        extra_headers: Sequence[tuple[str, str]] = (),
        head_only: bool = False,
        close_conn: bool = False,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self._send_bytes(
            status,
            raw,
            "application/json; charset=utf-8",
            no_store=True,
            echo_origin=echo_origin,
            extra_headers=extra_headers,
            head_only=head_only,
            close_conn=close_conn,
        )

    def _send_err(
        self,
        status: int,
        error_code: str,
        message: str,
        *,
        echo_origin: str | None = None,
        extra_headers: Sequence[tuple[str, str]] = (),
        head_only: bool = False,
        close_conn: bool = False,
    ) -> None:
        self._send_json(
            status,
            {"error_code": error_code, "message": message},
            echo_origin=echo_origin,
            extra_headers=extra_headers,
            head_only=head_only,
            close_conn=close_conn,
        )

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
        cmd = getattr(self, "command", "")
        if code == 501 or (cmd and cmd not in ALLOWED_METHODS):
            self._send_err(
                405,
                "method_not_allowed",
                "HTTP method not allowed.",
                extra_headers=(("Allow", ALLOW_HEADER),),
                close_conn=True,
            )
            return
        self._send_err(code, "bad_request", "Malformed HTTP request.", close_conn=True)

    def _client_ip(self) -> str:
        return str(self.client_address[0]) if self.client_address else "unknown"

    def _preflight_checks(self, path: str, *, is_post: bool, head_only: bool = False) -> tuple[bool, str | None]:
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) != 1:
            is_dup = len(host_headers) > 1
            self._send_err(
                400 if is_dup else 403,
                "invalid_host" if is_dup else "forbidden_host",
                "Exactly one Host header is required." if is_dup else "Host header is not allowed.",
                head_only=head_only,
                close_conn=True,
            )
            return False, None
        host_hdr = host_headers[0]
        if not is_allowed_host(host_hdr, self.svc.bind_host, self.svc.allowed_hosts):
            self._send_err(403, "forbidden_host", "Host header is not allowed.", head_only=head_only, close_conn=True)
            return False, None

        origin_hdr = self.headers.get("Origin")
        origin_ok, echo_origin = check_origin(
            origin_hdr,
            host_hdr,
            self.svc.allowed_origins,
            tls_enabled=self.svc.auth.tls_enabled,
        )
        if not origin_ok and (is_post or self.command == "OPTIONS"):
            self._send_err(403, "forbidden_origin", "Origin header is not allowed.", head_only=head_only, close_conn=True)
            return False, None
        if not origin_ok:
            echo_origin = None

        if self.command == "OPTIONS":
            return True, echo_origin

        if path == "/api/v1/auth/login" and is_post:
            allowed, retry = self.svc.login_limiter.allow(self._client_ip())
            if not allowed:
                self._send_err(
                    429,
                    "rate_limited",
                    "Too many login attempts. Please wait and try again.",
                    echo_origin=echo_origin,
                    extra_headers=(("Retry-After", str(retry)),),
                    close_conn=True,
                )
                return False, None
        elif path == "/api" or path.startswith("/api/") or path == "/metrics":
            allowed, retry = self.svc.api_limiter.allow(self._client_ip())
            if not allowed:
                self._send_err(
                    429,
                    "rate_limited",
                    "Rate limit exceeded. Please slow down.",
                    echo_origin=echo_origin,
                    extra_headers=(("Retry-After", str(retry)),),
                    head_only=head_only,
                )
                return False, None

        return True, echo_origin

    def _read_json_body(self, *, allow_empty: bool, echo_origin: str | None) -> dict[str, Any] | None:
        te_vals = [v.strip() for v in (self.headers.get_all("Transfer-Encoding") or []) if v.strip()]
        if te_vals:
            if len(te_vals) == 1 and te_vals[0].lower() == "chunked":
                self._send_err(411, "length_required", "Content-Length is required.", echo_origin=echo_origin, close_conn=True)
            else:
                self._send_err(400, "invalid_transfer_encoding", "Transfer-Encoding is not supported.", echo_origin=echo_origin, close_conn=True)
            return None
        cl_vals = [v.strip() for v in (self.headers.get_all("Content-Length") or [])]
        if len(set(cl_vals)) > 1:
            self._send_err(400, "invalid_length", "Conflicting Content-Length headers.", echo_origin=echo_origin, close_conn=True)
            return None
        raw_len = cl_vals[0] if cl_vals else None
        if raw_len is None or raw_len.strip() == "":
            length = 0
        else:
            try:
                length = int(raw_len.strip())
            except ValueError:
                self._send_err(400, "invalid_length", "Invalid Content-Length header.", echo_origin=echo_origin, close_conn=True)
                return None
            if length < 0:
                self._send_err(400, "invalid_length", "Invalid Content-Length header.", echo_origin=echo_origin, close_conn=True)
                return None
        if length > MAX_BODY_BYTES:
            self._send_err(413, "payload_too_large", "Request body exceeds 64 KiB limit.", echo_origin=echo_origin, close_conn=True)
            return None
        if length == 0:
            if allow_empty:
                return {}
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_err(415, "unsupported_media_type", "Content-Type must be application/json.", echo_origin=echo_origin)
                return None
            self._send_err(400, "empty_body", "JSON request body is required.", echo_origin=echo_origin)
            return None

        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self.rfile.read(length)
            self._send_err(415, "unsupported_media_type", "Content-Type must be application/json.", echo_origin=echo_origin)
            return None

        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite)
        except (UnicodeDecodeError, ValueError):
            self._send_err(400, "invalid_json", "Request body must be valid UTF-8 JSON.", echo_origin=echo_origin)
            return None
        if not isinstance(parsed, dict):
            self._send_err(400, "invalid_json", "JSON request body must be an object.", echo_origin=echo_origin)
            return None
        return parsed

    def _require_auth(
        self,
        *,
        require_admin: bool,
        require_csrf_if_cookie: bool,
        echo_origin: str | None,
        head_only: bool = False,
    ) -> AuthContext | None:
        ctx = self.svc.auth.authenticate(self.headers)
        close_on_err = require_csrf_if_cookie
        if not ctx.authenticated:
            self._send_err(401, "unauthorized", "Authentication required.", echo_origin=echo_origin, head_only=head_only, close_conn=close_on_err)
            return None
        if require_csrf_if_cookie and ctx.via_cookie:
            if not constant_time_eq(ctx.csrf_token, self.headers.get("X-CSRF-Token")):
                self._send_err(403, "csrf_invalid", "Missing or invalid X-CSRF-Token header.", echo_origin=echo_origin, head_only=head_only, close_conn=True)
                return None
        if require_admin and ctx.role != "admin":
            self._send_err(403, "forbidden", "Admin role is required for this action.", echo_origin=echo_origin, head_only=head_only, close_conn=close_on_err)
            return None
        return ctx

    def do_OPTIONS(self) -> None:
        path = urlsplit(self.path).path
        ok, echo_origin = self._preflight_checks(path, is_post=False)
        if not ok:
            return
        extra: list[tuple[str, str]] = [("Allow", ALLOW_HEADER)]
        if echo_origin:
            extra.extend(
                [
                    ("Access-Control-Allow-Methods", ALLOW_HEADER),
                    ("Access-Control-Allow-Headers", "Authorization, Content-Type, X-CSRF-Token"),
                    ("Access-Control-Max-Age", "600"),
                ]
            )
        self._send_bytes(204, b"", "text/plain; charset=utf-8", no_store=True, echo_origin=echo_origin, extra_headers=extra)

    def do_HEAD(self) -> None:
        self._handle_get(head_only=True)

    def do_GET(self) -> None:
        self._handle_get(head_only=False)

    def _handle_get(self, *, head_only: bool) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)
        ok, echo_origin = self._preflight_checks(path, is_post=False, head_only=head_only)
        if not ok:
            return

        try:
            if path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "version": VERSION,
                        "edition": EDITION,
                        "uptime_sec": round(time.monotonic() - self.svc.started_mono, 2),
                    },
                    echo_origin=echo_origin,
                    head_only=head_only,
                )
                return

            if path == "/api/v1/auth/status":
                ctx = self.svc.auth.authenticate(self.headers, touch=False)
                self._send_json(
                    200,
                    {
                        "authenticated": ctx.authenticated,
                        "role": ctx.role,
                        "auth_mode": ctx.auth_mode,
                        "tls_enabled": self.svc.auth.tls_enabled,
                        "expires_at_ms": ctx.expires_at_ms if ctx.authenticated else None,
                        "csrf_token": ctx.csrf_token if ctx.authenticated else None,
                    },
                    echo_origin=echo_origin,
                    head_only=head_only,
                )
                return

            if path == "/api/v1/auth/csrf":
                tok, cookie = self.svc.auth.issue_preauth_csrf()
                self._send_json(
                    200,
                    {"csrf_token": tok},
                    echo_origin=echo_origin,
                    extra_headers=(("Set-Cookie", cookie),),
                    head_only=head_only,
                )
                return

            if path != "/api" and not path.startswith("/api/") and path != "/metrics":
                self._serve_static(path, head_only=head_only, echo_origin=echo_origin)
                return

            ctx = self._require_auth(
                require_admin=False,
                require_csrf_if_cookie=False,
                echo_origin=echo_origin,
                head_only=head_only,
            )
            if ctx is None:
                return

            if path == "/metrics":
                snap = self.svc.ensure_snapshot()
                body = format_openmetrics(snap).encode("utf-8")
                self._send_bytes(
                    200,
                    body,
                    "text/plain; version=0.0.4; charset=utf-8",
                    no_store=True,
                    echo_origin=echo_origin,
                    head_only=head_only,
                )
                return

            if path == "/api/v1/snapshot":
                self._send_json(200, self.svc.ensure_snapshot(), echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/stream":
                self._serve_sse(head_only=head_only, echo_origin=echo_origin)
                return

            if path == "/api/v1/history":
                rng = qs.get("range", ["1h"])[0]
                self._send_json(200, self.svc.store.get_history(rng), echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/ssd":
                snap = self.svc.ensure_snapshot()
                mem = snap["memory"]
                payload = {
                    "ssd": snap["ssd"],
                    "volumes": snap["volumes"],
                    "nominal_tbw_presets": self.svc.advisories_doc.get("nominal_tbw_presets", []),
                    "by_category": snap["processes_summary"]["by_category"],
                    "top_writers": snap["top_writers"],
                    "smart_history": self.svc.store.get_smart_history(),
                    "daily_writers": self.svc.store.get_daily_writers(),
                    "ramdisk_advice": compute_ramdisk_advice(
                        snap["host"]["os_name"],
                        int(mem["available_bytes"]),
                        int(mem["swap_used_bytes"]),
                        int(mem["pressure_level"]),
                    ),
                }
                self._send_json(200, payload, echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/processes":
                self.svc.ensure_snapshot()
                limit = _parse_int_param(qs.get("limit", [None])[0], 250, min_val=1, max_val=1000, name="limit")
                orphans = _parse_bool_param(qs.get("orphans_only", [None])[0], False)
                order = qs.get("order", ["desc"])[0].lower()
                if order not in {"asc", "desc"}:
                    raise ValueError("order must be asc or desc.")
                result = self.svc.collector.query_processes(
                    category=qs.get("category", [""])[0],
                    q=qs.get("q", [""])[0],
                    sort=qs.get("sort", ["phys_written_bytes"])[0],
                    order=order,
                    limit=limit,
                    orphans_only=orphans,
                )
                self._send_json(200, result, echo_origin=echo_origin, head_only=head_only)
                return

            m_proc = _PROC_DETAIL_RE.match(path)
            if m_proc:
                self.svc.ensure_snapshot()
                detail = self.svc.collector.get_process_detail(int(m_proc.group(1)))
                if detail is None:
                    self._send_err(404, "not_found", "Process not found.", echo_origin=echo_origin, head_only=head_only)
                    return
                self._send_json(200, detail, echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/antigravity":
                self._send_json(200, self.svc.scanner.get_latest_report(), echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/quarantine":
                self._send_json(200, {"items": self.svc.store.list_quarantine_items()}, echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/alerts":
                limit = _parse_int_param(qs.get("limit", [None])[0], 200, min_val=1, max_val=1000, name="limit")
                data = self.svc.store.list_alerts(
                    state=qs.get("state", [""])[0],
                    severity=qs.get("severity", [""])[0],
                    category=qs.get("category", [""])[0],
                    limit=limit,
                )
                self._send_json(200, data, echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/policies":
                cfg = self.svc.get_settings()
                self._send_json(
                    200,
                    {
                        "guard_mode": cfg["guard_mode"],
                        "meeting_guard": cfg["meeting_guard"],
                        "policies": self.svc.store.list_policies(),
                    },
                    echo_origin=echo_origin,
                    head_only=head_only,
                )
                return

            if path == "/api/v1/audit":
                limit = _parse_int_param(qs.get("limit", [None])[0], 200, min_val=1, max_val=1000, name="limit")
                offset = _parse_int_param(qs.get("offset", [None])[0], 0, min_val=0, max_val=1_000_000, name="offset")
                self._send_json(200, self.svc.store.list_audit(limit=limit, offset=offset), echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/audit/verify":
                self._send_json(200, self.svc.store.verify_audit_chain(), echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/storage":
                cfg = self.svc.get_settings()
                stats = self.svc.store.get_storage_stats(
                    self_io=self.svc.collector.read_self_io(),
                    flush_interval_sec=int(cfg["flush_interval_sec"]),
                )
                self._send_json(200, stats, echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/settings":
                self._send_json(200, {"settings": self.svc.get_settings()}, echo_origin=echo_origin, head_only=head_only)
                return

            if path == "/api/v1/export":
                fmt = qs.get("format", ["json"])[0]
                redact = _parse_bool_param(qs.get("redact", [None])[0], True)
                cfg = self.svc.get_settings()
                raw_bytes, mime, fname, sha_hex = build_export(
                    fmt,
                    snapshot=self.svc.ensure_snapshot(),
                    agy_report=self.svc.scanner.get_latest_report(),
                    alerts=self.svc.store.list_alerts(limit=500),
                    audit_verify=self.svc.store.verify_audit_chain(),
                    storage_stats=self.svc.store.get_storage_stats(
                        self_io=self.svc.collector.read_self_io(),
                        flush_interval_sec=int(cfg["flush_interval_sec"]),
                    ),
                    redact=redact,
                    home_dir=self.svc.home_dir,
                )
                self._send_bytes(
                    200,
                    raw_bytes,
                    mime,
                    no_store=True,
                    echo_origin=echo_origin,
                    extra_headers=(
                        ("Content-Disposition", f'attachment; filename="{fname}"'),
                        ("X-Report-SHA256", sha_hex),
                    ),
                    head_only=head_only,
                )
                return

            self._send_err(404, "not_found", "Endpoint not found.", echo_origin=echo_origin, head_only=head_only)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except ValueError as exc:
            self._send_err(400, "invalid_request", str(exc), echo_origin=echo_origin, head_only=head_only)
        except Exception:
            LOGGER.exception("Unhandled GET error on %s", path)
            self._send_err(500, "internal_error", "An internal error occurred.", echo_origin=echo_origin, head_only=head_only, close_conn=True)

    def _serve_sse(self, *, head_only: bool, echo_origin: str | None) -> None:
        sub: queue.Queue[Any] | None = None
        if not head_only:
            sub = self.svc.subscribe_sse()
            if sub is None:
                self._send_err(
                    503,
                    "service_unavailable",
                    "Event stream capacity reached or server is shutting down.",
                    echo_origin=echo_origin,
                    close_conn=True,
                )
                return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self._write_security_headers(no_store=True, echo_origin=echo_origin)
            self.end_headers()
            self.close_connection = True
            if head_only or sub is None:
                return

            initial = self.svc.collector.get_latest_snapshot()
            if initial is not None:
                init_json = json.dumps(initial, separators=(",", ":"), allow_nan=False)
                init_frame = f"event: snapshot\ndata: {init_json}\n\n".encode()
                self.wfile.write(init_frame)
                self.wfile.flush()
            while not self.svc.stopping:
                try:
                    item = sub.get(timeout=self.svc.sse_heartbeat_sec)
                except queue.Empty:
                    hb = f'event: heartbeat\ndata: {{"ts_ms":{now_ms()}}}\n\n'.encode()
                    self.wfile.write(hb)
                    self.wfile.flush()
                    continue
                if item is _SSE_STOP:
                    break
                self.wfile.write(item)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True
        finally:
            if sub is not None:
                self.svc.unsubscribe_sse(sub)

    def _serve_static(self, raw_path: str, *, head_only: bool, echo_origin: str | None) -> None:
        decoded = unquote(raw_path)
        if "\x00" in decoded or "\\" in decoded or ".." in decoded.split("/"):
            self._send_err(403, "forbidden", "Invalid asset path.", echo_origin=echo_origin, head_only=head_only)
            return
        rel = "index.html" if decoded == "/" else decoded.lstrip("/")
        if any(part.startswith(".") for part in rel.split("/")):
            self._send_err(404, "not_found", "Asset not found.", echo_origin=echo_origin, head_only=head_only)
            return

        allowed_top = rel in {"index.html", "styles.css", "favicon.svg"} or rel.startswith(("js/", "assets/"))
        ext = os.path.splitext(rel)[1].lower()
        if not allowed_top:
            # SPA fallback only for extensionless navigation routes.
            if ext:
                self._send_err(404, "not_found", "Asset not found.", echo_origin=echo_origin, head_only=head_only)
                return
            rel = "index.html"
            ext = ".html"

        mime = STATIC_MIME_TYPES.get(ext)
        if mime is None:
            self._send_err(404, "not_found", "Asset not found.", echo_origin=echo_origin, head_only=head_only)
            return

        candidate = os.path.join(self.svc.web_dir, rel)
        resolved = resolve_within_roots(candidate, [self.svc.web_dir], allow_root=False)
        if resolved is None or not os.path.isfile(resolved):
            self._send_err(404, "not_found", "Asset not found.", echo_origin=echo_origin, head_only=head_only)
            return

        with open(resolved, "rb") as fh:
            data = fh.read()
        self._send_bytes(
            200,
            data,
            mime,
            no_store=(ext == ".html"),
            echo_origin=echo_origin,
            head_only=head_only,
        )

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        ok, echo_origin = self._preflight_checks(path, is_post=True)
        if not ok:
            return

        try:
            if path == "/api/v1/auth/login":
                if not self.svc.auth.verify_preauth_csrf(self.headers):
                    self._send_err(403, "csrf_invalid", "Missing or invalid X-CSRF-Token header.", echo_origin=echo_origin, close_conn=True)
                    return
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                token = _req_str(body, "token", max_len=512)
                role = self.svc.auth.verify_token(token)
                if role is None:
                    self._send_err(401, "invalid_credentials", "Invalid access token.", echo_origin=echo_origin)
                    return
                rec, cookie = self.svc.auth.create_session_cookie(role)
                self._send_json(
                    200,
                    {
                        "authenticated": True,
                        "role": role,
                        "csrf_token": rec.csrf_token,
                        "expires_at_ms": rec.expires_at_ms,
                    },
                    echo_origin=echo_origin,
                    extra_headers=(("Set-Cookie", cookie),),
                )
                return

            if path == "/api/v1/auth/logout":
                ctx = self._require_auth(require_admin=False, require_csrf_if_cookie=True, echo_origin=echo_origin)
                if ctx is None:
                    return
                body = self._read_json_body(allow_empty=True, echo_origin=echo_origin)
                if body is None:
                    return
                self.svc.auth.sessions.invalidate(ctx.raw_session_id)
                self._send_json(
                    200,
                    {"ok": True},
                    echo_origin=echo_origin,
                    extra_headers=(("Set-Cookie", self.svc.auth.clear_session_cookie()),),
                )
                return

            ctx = self._require_auth(require_admin=True, require_csrf_if_cookie=True, echo_origin=echo_origin)
            if ctx is None:
                return
            actor = f"{ctx.role}:{ctx.auth_mode}"

            m_act = _PROC_ACTION_RE.match(path)
            if m_act:
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                self.svc.ensure_snapshot()
                dry_run = _opt_bool(body, "dry_run", False)
                reason = _opt_reason(body)
                cfg = self.svc.get_settings()
                status, res = execute_process_action(
                    int(m_act.group(1)),
                    body.get("action", ""),
                    store=self.svc.store,
                    processes_by_pid=self.svc.collector.get_processes_by_pid(),
                    nice_delta=body.get("nice_delta", 10),
                    dry_run=dry_run,
                    reason=reason,
                    actor=actor,
                    extra_protected=cfg["protected_names"],
                    kill_fn=self.svc.kill_fn,
                    setpriority_fn=self.svc.setpriority_fn,
                    getpriority_fn=self.svc.getpriority_fn,
                )
                self._send_json(status, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/antigravity/scan":
                body = self._read_json_body(allow_empty=True, echo_origin=echo_origin)
                if body is None:
                    return
                deep = _opt_bool(body, "include_deep_sizes", False)
                report = self.svc.run_scan(include_deep_sizes=deep)
                self._send_json(200, report, echo_origin=echo_origin)
                return

            if path == "/api/v1/antigravity/probe-log":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                target_path = _req_str(body, "path")
                dur = body.get("duration_ms", 3000)
                iv = body.get("interval_ms", 20)
                if isinstance(dur, bool) or not isinstance(dur, int):
                    raise ValueError("duration_ms must be an integer.")
                if isinstance(iv, bool) or not isinstance(iv, int):
                    raise ValueError("interval_ms must be an integer.")
                cfg = self.svc.get_settings()
                res = probe_task_log(
                    target_path,
                    cfg["gemini_roots"],
                    duration_ms=dur,
                    interval_ms=iv,
                    agy_io_fn=self.svc.collector.get_agy_write_totals,
                    home_dir=self.svc.home_dir,
                )
                self._send_json(200, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/antigravity/update-component":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                component = _req_str(body, "component", max_len=64)
                dry_run = _opt_bool(body, "dry_run", True)
                cfg = self.svc.get_settings()
                status, res = update_component(
                    component,
                    dry_run=dry_run,
                    store=self.svc.store,
                    report=self.svc.scanner.get_latest_report(),
                    gemini_roots=cfg["gemini_roots"],
                    actor=actor,
                    home_dir=self.svc.home_dir,
                    rescan_fn=lambda: self.svc.run_scan(include_deep_sizes=False),
                    run_fn=self.svc.updater_run_fn,
                    update_lock=self.svc._update_lock,
                )
                self._send_json(status, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/workspace/audit":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                ws_path = _req_str(body, "path")
                cfg = self.svc.get_settings()
                res = audit_workspace(ws_path, cfg["workspace_roots"], home_dir=self.svc.home_dir)
                self._send_json(200, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/workspace/apply-exclusions":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                ws_path = _req_str(body, "path")
                target = _req_str(body, "target", max_len=64)
                dry_run = _opt_bool(body, "dry_run", True)
                cfg = self.svc.get_settings()
                res = apply_workspace_exclusions(
                    ws_path,
                    target,
                    cfg["workspace_roots"],
                    store=self.svc.store,
                    quarantine_dir=cfg["quarantine_dir"],
                    dry_run=dry_run,
                    actor=actor,
                    home_dir=self.svc.home_dir,
                )
                self._send_json(200, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/remediate":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                kind = _req_str(body, "kind", max_len=64)
                paths = body.get("paths")
                if not isinstance(paths, list) or not (1 <= len(paths) <= 100) or not all(
                    isinstance(p, str) and len(p) <= 4096 for p in paths
                ):
                    raise ValueError("paths must be a list of 1 to 100 strings.")
                compress = _opt_bool(body, "compress", True)
                dry_run = _opt_bool(body, "dry_run", True)
                reason = _opt_reason(body)
                cfg = self.svc.get_settings()
                kwargs: dict[str, Any] = {}
                if self.svc.pid_alive_fn is not None:
                    kwargs["pid_alive_fn"] = self.svc.pid_alive_fn
                res = remediate_paths(
                    kind,
                    paths,
                    store=self.svc.store,
                    gemini_roots=cfg["gemini_roots"],
                    quarantine_dir=cfg["quarantine_dir"],
                    compress=compress,
                    dry_run=dry_run,
                    reason=reason,
                    actor=actor,
                    **kwargs,
                )
                self._send_json(200, res, echo_origin=echo_origin)
                return

            m_rest = _QUARANTINE_RESTORE_RE.match(path)
            if m_rest:
                body = self._read_json_body(allow_empty=True, echo_origin=echo_origin)
                if body is None:
                    return
                dry_run = _opt_bool(body, "dry_run", False)
                item_id = unquote(m_rest.group(1))
                cfg = self.svc.get_settings()
                existing_item = self.svc.store.get_quarantine_item(item_id)
                item_kind = existing_item["item_kind"] if existing_item is not None else ""
                if item_kind == "workspace_backup":
                    restore_roots = list(cfg["workspace_roots"])
                elif item_kind in {"task_log", "stale_daemon", "crash_log"}:
                    restore_roots = list(cfg["gemini_roots"])
                else:
                    restore_roots = []
                status, res = restore_quarantine_item(
                    item_id,
                    store=self.svc.store,
                    allowed_roots=restore_roots,
                    quarantine_dir=cfg["quarantine_dir"],
                    dry_run=dry_run,
                    actor=actor,
                    home_dir=self.svc.home_dir,
                )
                self._send_json(status, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/cycle/preflight":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                pids = _validate_pids_list(body.get("pids"))
                self.svc.ensure_snapshot()
                cfg = self.svc.get_settings()
                res = self.svc.cycle_manager.preflight(
                    pids,
                    processes_by_pid=self.svc.collector.get_processes_by_pid(),
                    agy_report=self.svc.scanner.get_latest_report(),
                    extra_protected=cfg["protected_names"],
                )
                self._send_json(200, res, echo_origin=echo_origin)
                return

            if path == "/api/v1/cycle/execute":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                pids = _validate_pids_list(body.get("pids"))
                dry_run = _opt_bool(body, "dry_run", True)
                force = _opt_bool(body, "force_if_busy", False)
                reason = _opt_reason(body)
                self.svc.ensure_snapshot()
                cfg = self.svc.get_settings()
                res = self.svc.cycle_manager.execute(
                    pids,
                    store=self.svc.store,
                    processes_by_pid=self.svc.collector.get_processes_by_pid(),
                    agy_report=self.svc.scanner.get_latest_report(),
                    dry_run=dry_run,
                    force_if_busy=force,
                    reason=reason,
                    actor=actor,
                    extra_protected=cfg["protected_names"],
                )
                self._send_json(200, res, echo_origin=echo_origin)
                return

            m_alert = _ALERT_STATE_RE.match(path)
            if m_alert:
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                alert_id = unquote(m_alert.group(1))
                if not _SAFE_ID_RE.match(alert_id):
                    raise ValueError("Invalid alert ID.")
                new_state = _req_str(body, "state", max_len=64)
                updated = self.svc.store.set_alert_state(
                    alert_id, new_state, mute_minutes=body.get("mute_minutes")
                )
                if updated is None:
                    self._send_err(404, "not_found", "Alert not found.", echo_origin=echo_origin)
                    return
                entry = self.svc.store.append_audit(
                    actor=actor,
                    action="alert.state",
                    target=alert_id,
                    outcome="ok",
                    detail={"state": new_state},
                )
                self._send_json(200, {"ok": True, "alert": updated, "audit_seq": entry["seq"]}, echo_origin=echo_origin)
                return

            if path == "/api/v1/policies":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                settings_patch: dict[str, Any] = {}
                if "guard_mode" in body:
                    gm = body["guard_mode"]
                    if not isinstance(gm, str) or gm not in ALLOWED_GUARD_MODES:
                        raise ValueError("guard_mode must be observe, dry_run, or protect.")
                    settings_patch["guard_mode"] = gm
                if "meeting_guard" in body:
                    settings_patch["meeting_guard"] = _opt_bool(body, "meeting_guard", False)
                changed_rules = 0
                if "policies" in body:
                    pols = body["policies"]
                    if not isinstance(pols, list) or not all(isinstance(p, dict) for p in pols):
                        raise ValueError("policies must be a list of objects.")
                    changed_rules = self.svc.store.update_policies(pols)
                if settings_patch:
                    self.svc.update_settings(settings_patch, actor=actor)
                if changed_rules > 0:
                    self.svc.store.append_audit(
                        actor=actor,
                        action="policies.update",
                        target="policies",
                        outcome="ok",
                        detail={"changed_rules": changed_rules},
                    )
                cfg = self.svc.get_settings()
                self._send_json(
                    200,
                    {
                        "guard_mode": cfg["guard_mode"],
                        "meeting_guard": cfg["meeting_guard"],
                        "policies": self.svc.store.list_policies(),
                    },
                    echo_origin=echo_origin,
                )
                return

            if path == "/api/v1/storage/action":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                action = body.get("action")
                if not isinstance(action, str) or action not in ALLOWED_STORAGE_ACTIONS:
                    raise ValueError("action must be flush, compact, integrity_check, or benchmark.")
                cfg = self.svc.get_settings()
                if action == "flush":
                    detail = self.svc.store.flush(
                        self_io=self.svc.collector.read_self_io(),
                        retention_1m_days=int(cfg["retention_1m_days"]),
                        retention_1h_days=int(cfg["retention_1h_days"]),
                        retention_1d_days=int(cfg["retention_1d_days"]),
                    )
                    msg = "Flushed pending rollups to storage."
                    ok_flag = True
                elif action == "compact":
                    detail = self.svc.store.compact()
                    msg = "Ran incremental vacuum and WAL truncate."
                    ok_flag = True
                elif action == "integrity_check":
                    detail = self.svc.store.integrity_check()
                    ok_flag = bool(detail["ok"])
                    msg = "SQLite quick_check passed." if ok_flag else "SQLite quick_check reported issues."
                else:
                    detail = run_storage_benchmark(sample_count=_HTTP_BENCH_SAMPLES, flush_batch_size=60)
                    self.svc.store.set_last_benchmark(detail)
                    msg = f"Completed temporary storage benchmark ({_HTTP_BENCH_SAMPLES} samples)."
                    ok_flag = True
                entry = self.svc.store.append_audit(
                    actor=actor,
                    action=f"storage.{action}",
                    target=self.svc.store.db_path,
                    outcome="ok" if ok_flag else "failed",
                    detail={"action": action},
                )
                self._send_json(
                    200,
                    {"ok": ok_flag, "action": action, "message": msg, "detail": detail, "audit_seq": entry["seq"]},
                    echo_origin=echo_origin,
                )
                return

            if path == "/api/v1/settings":
                body = self._read_json_body(allow_empty=False, echo_origin=echo_origin)
                if body is None:
                    return
                updated = self.svc.update_settings(body, actor=actor)
                self._send_json(200, {"settings": updated}, echo_origin=echo_origin)
                return

            self._send_err(404, "not_found", "Endpoint not found.", echo_origin=echo_origin)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except PermissionError as exc:
            self._send_err(403, "forbidden", str(exc), echo_origin=echo_origin)
        except FileNotFoundError as exc:
            self._send_err(404, "not_found", str(exc), echo_origin=echo_origin)
        except ValueError as exc:
            self._send_err(400, "invalid_request", str(exc), echo_origin=echo_origin)
        except Exception:
            LOGGER.exception("Unhandled POST error on %s", path)
            self._send_err(500, "internal_error", "An internal error occurred.", echo_origin=echo_origin, close_conn=True)


def create_app(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    service: GuardService,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> GuardHTTPServer:
    """Create and optionally TLS-wrap a ``GuardHTTPServer`` (supports ``port=0``)."""
    server = GuardHTTPServer((host, port), GuardRequestHandler, service)
    if tls_cert and tls_key:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
            server.socket = ctx.wrap_socket(
                server.socket, server_side=True, do_handshake_on_connect=False
            )
        except BaseException:
            server.server_close()
            raise
    return server
