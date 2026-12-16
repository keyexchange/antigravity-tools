#!/usr/bin/env python3
"""Cross-edition conformance and bidirectional SQLite interop suite.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0

Validates that the Python and Rust editions of Antigravity Guard satisfy the
same HTTP, SSE, OpenMetrics, security, redaction, interlock, and SQLite 3
schema + SHA-256 audit-chain contract (contracts/CONTRACT.md).

Can test:
  - Already-running servers via --python-url / --rust-url (with --admin-token / --viewer-token)
  - Freshly spawned Python server (default) and optional --rust-bin (native or inside Linux)
  - Bidirectional SQLite interop when --rust-bin is provided
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

REQUIRED_SNAPSHOT_KEYS = {
    "schema_version",
    "edition",
    "version",
    "captured_at_ms",
    "sample_seq",
    "host",
    "health",
    "cpu",
    "memory",
    "ssd",
    "volumes",
    "thermal",
    "battery",
    "network",
    "fds",
    "processes_summary",
    "top_writers",
    "top_memory",
    "top_cpu",
    "leak_suspects",
    "agy_summary",
    "self_budget",
    "alerts_summary",
    "settings_summary",
}

REQUIRED_SECURITY_HEADERS = {
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
}

EXPECTED_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)

CANARY_DAEMON_TOKEN = "canary-secret-do-not-leak-9f8e7d6c"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def raw_request(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], list[str], bytes]:
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        set_cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
        return resp.status, hdrs, set_cookies, data
    finally:
        conn.close()


def read_sse_first_event(base_url: str, token: str, timeout: float = 8.0) -> tuple[int, str]:
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=timeout)
    try:
        conn.request("GET", "/api/v1/stream", headers={"Authorization": f"Bearer {token}", "Accept": "text/event-stream"})
        resp = conn.getresponse()
        status = resp.status
        if status != 200:
            return status, resp.read().decode("utf-8", "replace")
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(buf) < 262144:
            line = resp.fp.readline(65536)
            if not line:
                break
            buf.extend(line)
            if b"\n\n" in buf and b"data:" in buf:
                break
        return status, buf.decode("utf-8", "replace")
    finally:
        conn.close()


def wait_healthy(base_url: str, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            st, _, _, body = raw_request(base_url, "GET", "/healthz", timeout=2.0)
            if st == 200:
                return json.loads(body)
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(0.15)
    raise RuntimeError(f"Server {base_url} did not become healthy: {last_err}")


def create_sample_gemini_tree(base: Path) -> dict[str, Path]:
    agy = base / "antigravity"
    tasks = agy / "brain" / "conv-0001" / ".system_generated" / "tasks"
    tasks.mkdir(parents=True, exist_ok=True)
    (agy / "brain" / "conv-0002").mkdir(parents=True, exist_ok=True)
    (agy / "annotations").mkdir(parents=True, exist_ok=True)
    (agy / "annotations" / "conv-0001.pbtxt").write_text("title: 'one'\n", encoding="utf-8")

    old_log = tasks / "task-1.log"
    old_log.write_bytes(b"line\n" * 2048)
    old_ts = time.time() - 3600
    os.utime(old_log, (old_ts, old_ts))

    hot_log = tasks / "task-2.log"
    hot_log.write_bytes(b"active output\n")

    daemon_dir = agy / "daemon"
    daemon_dir.mkdir(parents=True, exist_ok=True)
    dead_hub = daemon_dir / "hub_59999.json"
    dead_hub.write_text(
        json.dumps(
            {
                "pid": 999999,
                "httpPort": 59999,
                "httpsPort": 60000,
                "lsVersion": "2.40.0",
                "csrfToken": CANARY_DAEMON_TOKEN,
            }
        ),
        encoding="utf-8",
    )

    conv_dir = agy / "conversations"
    conv_dir.mkdir(parents=True, exist_ok=True)
    db_file = conv_dir / "conv-0001.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA page_size = 32768")
    conn.execute("CREATE TABLE steps (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO steps VALUES (1, 'hello')")
    conn.commit()
    conn.close()

    bin_dir = base / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "agy.version.json").write_text(
        json.dumps({"schemaVersion": 1, "version": "1.5.31", "installedAt": int(time.time() * 1000)}),
        encoding="utf-8",
    )

    ws = base / "workspace"
    (ws / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
    (ws / "target").mkdir(parents=True, exist_ok=True)
    return {"root": base, "old_log": old_log, "hot_log": hot_log, "dead_hub": dead_hub, "db_file": db_file, "ws": ws}


def cookie_pair(set_cookies: list[str], name_suffix: str) -> tuple[str, str]:
    for sc in set_cookies:
        first = sc.split(";", 1)[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            if k.endswith(name_suffix):
                return k, v
    return "", ""


def check_server(
    label: str,
    base_url: str,
    expected_edition: str,
    admin_token: str,
    viewer_token: str,
    sample_paths: dict[str, str] | None = None,
    check_rate_limit: bool = False,
) -> list[str]:
    failures: list[str] = []
    passed = 0

    def expect(cond: bool, msg: str) -> None:
        nonlocal passed
        if cond:
            passed += 1
        else:
            failures.append(f"[{label}] {msg}")

    expected_ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

    # 1. /healthz + security headers
    st, hdrs, _, body = raw_request(base_url, "GET", "/healthz")
    expect(st == 200, f"/healthz status={st}")
    hz = json.loads(body)
    expect(hz.get("status") == "ok", f"/healthz status field={hz}")
    expect(hz.get("version") == expected_ver, f"/healthz version={hz.get('version')} != {expected_ver}")
    expect(hz.get("edition") == expected_edition, f"/healthz edition={hz.get('edition')} != {expected_edition}")
    for h in REQUIRED_SECURITY_HEADERS:
        expect(h in hdrs, f"missing security header {h}")
    csp = hdrs.get("content-security-policy", "")
    expect(csp == EXPECTED_CSP, f"CSP mismatch: {csp!r}")
    expect("server" not in hdrs, f"unexpected Server header: {hdrs.get('server')!r}")
    expect(hdrs.get("x-content-type-options") == "nosniff", "bad x-content-type-options")
    expect(hdrs.get("x-frame-options") == "DENY", "bad x-frame-options")

    # 2. Method allow-list
    for bad_method in ("PUT", "DELETE", "PATCH", "TRACE"):
        st, bhdrs, _, _ = raw_request(base_url, bad_method, "/api/v1/settings")
        expect(st == 405, f"{bad_method} returned {st}, expected 405")
        allow = bhdrs.get("allow", "")
        expect(all(m in allow for m in ("GET", "HEAD", "POST", "OPTIONS")), f"{bad_method} missing Allow header: {allow!r}")

    # 3. DNS rebinding Host check + /api without trailing slash + CORS no credentials
    st, _, _, _ = raw_request(base_url, "GET", "/healthz", headers={"Host": "evil.example.com"})
    expect(st == 403, f"evil Host returned {st}, expected 403")
    st, _, _, _ = raw_request(base_url, "GET", "/healthz", headers={"Host": "localhost:abc"})
    expect(st == 403, f"bad-port Host returned {st}, expected 403")
    st, _, _, _ = raw_request(base_url, "GET", "/healthz", headers={"Host": "localhost:8765@evil.com"})
    expect(st == 403, f"at-sign Host returned {st}, expected 403")
    st, _, _, body = raw_request(base_url, "GET", "/api")
    expect(st in (401, 404) and b"<html" not in body.lower(), f"GET /api returned {st}")
    st, ohdrs, _, _ = raw_request(base_url, "OPTIONS", "/api/v1/snapshot", headers={"Origin": base_url})
    expect(st in (200, 204), f"OPTIONS returned {st}")
    expect("access-control-allow-credentials" not in ohdrs, "unexpected Access-Control-Allow-Credentials header")

    # 4. Unauthenticated 401
    for route in ("/api/v1/snapshot", "/api/v1/ssd", "/api/v1/processes", "/api/v1/antigravity", "/api/v1/storage", "/metrics"):
        st, _, _, _ = raw_request(base_url, "GET", route)
        expect(st == 401, f"unauth GET {route} returned {st}, expected 401")

    # 5. Token in query string must NOT authenticate
    st, _, _, _ = raw_request(base_url, "GET", f"/api/v1/snapshot?token={urllib.parse.quote(admin_token)}")
    expect(st == 401, f"query-param token returned {st}, expected 401")

    # 6. Pre-auth CSRF + login flow
    st, _, _, _ = raw_request(
        base_url,
        "POST",
        "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"token": admin_token}).encode(),
    )
    expect(st == 403, f"login without CSRF returned {st}, expected 403")

    st, _, scs, body = raw_request(base_url, "GET", "/api/v1/auth/csrf")
    expect(st == 200, f"/auth/csrf status={st}")
    pre_csrf = json.loads(body).get("csrf_token", "")
    ck_name, ck_val = cookie_pair(scs, "agy_guard_csrf")
    expect(bool(pre_csrf and ck_val), "missing pre-auth CSRF cookie/token")

    # Wrong token -> 401
    st, _, _, _ = raw_request(
        base_url,
        "POST",
        "/api/v1/auth/login",
        headers={"Content-Type": "application/json", "X-CSRF-Token": pre_csrf, "Cookie": f"{ck_name}={ck_val}"},
        body=json.dumps({"token": "definitely-wrong-token"}).encode(),
    )
    expect(st == 401, f"wrong login token returned {st}, expected 401")

    # Cross-origin POST -> 403
    st, _, _, _ = raw_request(
        base_url,
        "POST",
        "/api/v1/auth/login",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://evil.example.com",
            "X-CSRF-Token": pre_csrf,
            "Cookie": f"{ck_name}={ck_val}",
        },
        body=json.dumps({"token": admin_token}).encode(),
    )
    expect(st == 403, f"cross-origin login returned {st}, expected 403")

    # Valid login -> HttpOnly SameSite=Strict cookie
    st, _, scs, body = raw_request(
        base_url,
        "POST",
        "/api/v1/auth/login",
        headers={"Content-Type": "application/json", "X-CSRF-Token": pre_csrf, "Cookie": f"{ck_name}={ck_val}"},
        body=json.dumps({"token": admin_token}).encode(),
    )
    expect(st == 200, f"valid login status={st} body={body[:200]!r}")
    login_data = json.loads(body) if st == 200 else {}
    sess_csrf = login_data.get("csrf_token", "")
    sk_name, sk_val = cookie_pair(scs, "agy_guard_session")
    sess_sc = next((s for s in scs if "agy_guard_session" in s), "")
    expect("httponly" in sess_sc.lower() and "samesite=strict" in sess_sc.lower(), f"weak session cookie: {sess_sc}")

    # Cookie POST without CSRF -> 403
    st, _, _, _ = raw_request(
        base_url,
        "POST",
        "/api/v1/storage/action",
        headers={"Content-Type": "application/json", "Cookie": f"{sk_name}={sk_val}"},
        body=b'{"action":"integrity_check"}',
    )
    expect(st == 403, f"cookie POST without CSRF returned {st}, expected 403")

    # Cookie POST with CSRF -> 200
    st, _, _, body = raw_request(
        base_url,
        "POST",
        "/api/v1/storage/action",
        headers={"Content-Type": "application/json", "Cookie": f"{sk_name}={sk_val}", "X-CSRF-Token": sess_csrf},
        body=b'{"action":"integrity_check"}',
    )
    expect(st == 200, f"cookie POST with CSRF returned {st} body={body[:200]!r}")

    # 7. Oversized body -> 413 & wrong Content-Type -> 415
    admin_hdr = {"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_token}", "Content-Type": "application/json"}
    st, _, _, _ = raw_request(base_url, "POST", "/api/v1/settings", headers=admin_hdr, body=b"x" * 70000)
    expect(st == 413, f"oversized body returned {st}, expected 413")
    st, _, _, _ = raw_request(
        base_url,
        "POST",
        "/api/v1/settings",
        headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "text/plain"},
        body=b'{"rated_tbw":300}',
    )
    expect(st == 415, f"text/plain POST returned {st}, expected 415")

    # 8. RBAC: viewer can GET, cannot POST
    st, hdrs, _, body = raw_request(base_url, "GET", "/api/v1/snapshot", headers=viewer_hdr)
    expect(st == 200, f"viewer GET /snapshot status={st}")
    expect(hdrs.get("cache-control") == "no-store", f"missing no-store: {hdrs.get('cache-control')}")
    snap = json.loads(body) if st == 200 else {}
    missing_keys = sorted(REQUIRED_SNAPSHOT_KEYS - set(snap.keys()))
    expect(not missing_keys, f"snapshot missing keys: {missing_keys}")
    expect(snap.get("schema_version") == "1.0.0", f"snapshot schema_version={snap.get('schema_version')!r}")
    expect(snap.get("version") == expected_ver, f"snapshot version={snap.get('version')!r}")
    expect(0 <= snap.get("health", {}).get("score", -1) <= 100, "invalid health score")

    st, _, _, _ = raw_request(base_url, "POST", "/api/v1/storage/action", headers=viewer_hdr, body=b'{"action":"flush"}')
    expect(st == 403, f"viewer POST returned {st}, expected 403")

    # 9. Core GET endpoints
    for route in (
        "/api/v1/ssd",
        "/api/v1/history?range=1h",
        "/api/v1/history?range=24h",
        "/api/v1/history?range=30d",
        "/api/v1/history?range=all",
        "/api/v1/processes?limit=25",
        "/api/v1/antigravity",
        "/api/v1/quarantine",
        "/api/v1/alerts",
        "/api/v1/policies",
        "/api/v1/audit",
        "/api/v1/audit/verify",
        "/api/v1/storage",
        "/api/v1/settings",
    ):
        st, _, _, b = raw_request(base_url, "GET", route, headers=viewer_hdr)
        expect(st == 200, f"GET {route} status={st} body={b[:160]!r}")
        if route == "/api/v1/policies" and st == 200:
            expect(len(json.loads(b).get("policies", [])) == 14, "expected 14 default policies")
        if route == "/api/v1/audit/verify" and st == 200:
            expect(json.loads(b).get("valid") is True, f"audit chain invalid: {b!r}")
        if route == "/api/v1/storage" and st == 200:
            sd = json.loads(b)
            expect(sd.get("schema_version") == 1, f"schema_version={sd.get('schema_version')}")
            expect(sd.get("pragmas", {}).get("page_size") == 4096, f"page_size={sd.get('pragmas')}")

    # 10. OpenMetrics /metrics
    st, hdrs, _, body = raw_request(base_url, "GET", "/metrics", headers=viewer_hdr)
    mtxt = body.decode("utf-8", "replace")
    expect(st == 200 and "agy_guard_health_score" in mtxt, f"/metrics status={st}")
    expect("text/plain" in hdrs.get("content-type", ""), f"/metrics content-type={hdrs.get('content-type')!r}")
    expect("# TYPE agy_guard_health_score gauge" in mtxt, "missing gauge TYPE for health_score")
    ssd_avail = bool(snap.get("ssd", {}).get("available"))
    if not ssd_avail:
        nvme_lines = [ln for ln in mtxt.splitlines() if "agy_guard_nvme_" in ln]
        expect(len(nvme_lines) == 0, f"NVMe metrics emitted when ssd.available=false: {nvme_lines[:3]}")
    else:
        expect("# TYPE agy_guard_nvme_bytes_written_total counter" in mtxt, "expected counter TYPE for nvme_bytes_written_total")
        expect("# TYPE agy_guard_nvme_bytes_read_total counter" in mtxt, "expected counter TYPE for nvme_bytes_read_total")
        expect("# TYPE agy_guard_nvme_media_errors_total counter" in mtxt, "expected counter TYPE for nvme_media_errors_total")

    # 11. SSE /api/v1/stream
    st, sse_txt = read_sse_first_event(base_url, viewer_token)
    expect(st == 200 and "data:" in sse_txt, f"/stream status={st} txt={sse_txt[:120]!r}")

    # 12. Process safety interlocks (PID 0, PID 1)
    for pid in (0, 1):
        st, _, _, _ = raw_request(base_url, "POST", f"/api/v1/processes/{pid}/action", headers=admin_hdr, body=b'{"action":"term"}')
        expect(st == 403, f"kill PID {pid} returned {st}, expected 403")

    # 13. Path traversal on static & probe-log
    st, _, _, _ = raw_request(base_url, "GET", "/../../etc/passwd")
    expect(st in (400, 403, 404), f"static traversal returned {st}")
    st, _, _, _ = raw_request(
        base_url, "POST", "/api/v1/antigravity/probe-log", headers=admin_hdr, body=b'{"path":"/etc/passwd","duration_ms":200}'
    )
    expect(st in (400, 403), f"probe-log /etc/passwd returned {st}")

    # 14. Export formats + SHA-256 header + CSV header + redaction
    for fmt in ("json", "csv", "markdown"):
        st, hdrs, _, body = raw_request(base_url, "GET", f"/api/v1/export?format={fmt}&redact=true", headers=viewer_hdr)
        expect(st == 200 and "attachment" in hdrs.get("content-disposition", ""), f"export {fmt} status={st}")
        rep_sha = hdrs.get("x-report-sha256", "")
        expect(rep_sha == hashlib.sha256(body).hexdigest(), f"export {fmt} sha256 mismatch")
        if fmt == "csv" and st == 200:
            first_line = body.decode("utf-8", "replace").splitlines()[0].strip()
            expect(first_line == "section,metric,reading,unit", f"unexpected CSV header: {first_line!r}")

    # 15. Static UI index.html
    st, _, _, body = raw_request(base_url, "GET", "/")
    expect(st == 200 and b"<html" in body.lower(), f"GET / status={st}")

    # 16. Sample-tree forensic scan, token redaction, quarantine & restore, workspace audit
    if sample_paths:
        st, _, _, body = raw_request(base_url, "POST", "/api/v1/antigravity/scan", headers=admin_hdr, body=b"{}")
        expect(st == 200, f"scan status={st}")
        expect(CANARY_DAEMON_TOKEN.encode() not in body, "CRITICAL: daemon csrfToken leaked in scan response!")
        expect(b"csrfToken" not in body, "csrfToken key leaked in scan response!")
        rep = json.loads(body) if st == 200 else {}
        expect(rep.get("sqlite_audit", {}).get("page_size_32k_count", 0) >= 1, "expected 32k SQLite DB detected")
        expect(rep.get("idle_churn", {}).get("unannotated_backlog", 0) >= 1, "expected unannotated backlog >= 1")

        # Probe log
        st, _, _, body = raw_request(
            base_url,
            "POST",
            "/api/v1/antigravity/probe-log",
            headers=admin_hdr,
            body=json.dumps({"path": sample_paths["old_log"], "duration_ms": 200, "interval_ms": 50}).encode(),
        )
        expect(st == 200, f"probe-log status={st} body={body[:200]!r}")

        # Update component: viewer 403, unknown 400, default dry_run=true on allow-listed components
        st, _, _, _ = raw_request(
            base_url,
            "POST",
            "/api/v1/antigravity/update-component",
            headers=viewer_hdr,
            body=b'{"component":"agy_cli"}',
        )
        expect(st == 403, f"update-component viewer returned {st}, expected 403")
        st, _, _, _ = raw_request(
            base_url,
            "POST",
            "/api/v1/antigravity/update-component",
            headers=admin_hdr,
            body=b'{"component":"not_a_real_component"}',
        )
        expect(st == 400, f"update-component unknown returned {st}, expected 400")
        for comp in ("antigravity_desktop", "agy_cli", "language_server"):
            st, _, _, body = raw_request(
                base_url,
                "POST",
                "/api/v1/antigravity/update-component",
                headers=admin_hdr,
                body=json.dumps({"component": comp}).encode(),
            )
            upd = json.loads(body) if st == 200 else {}
            expect(
                st == 200
                and upd.get("dry_run") is True
                and upd.get("outcome") == "dry_run"
                and upd.get("component") == comp
                and isinstance(upd.get("manual_steps"), list)
                and isinstance(upd.get("requires_restart_of_pids"), list)
                and upd.get("method") in {"cli_update", "vscode_cli", "homebrew_cask", "open_app", "manual_only"},
                f"update-component dry_run failed for {comp}: status={st} body={body[:240]!r}",
            )

        # Hot log refused for quarantine
        st, _, _, body = raw_request(
            base_url,
            "POST",
            "/api/v1/remediate",
            headers=admin_hdr,
            body=json.dumps({"kind": "quarantine_task_log", "paths": [sample_paths["hot_log"]], "dry_run": False}).encode(),
        )
        expect(st == 200 and json.loads(body)["results"][0]["ok"] is False, f"hot log should be refused: {body!r}")

        # Old log default dry_run (omitted -> true) -> apply -> restore
        st, _, _, body = raw_request(
            base_url,
            "POST",
            "/api/v1/remediate",
            headers=admin_hdr,
            body=json.dumps({"kind": "quarantine_task_log", "paths": [sample_paths["old_log"]]}).encode(),
        )
        dr = json.loads(body) if st == 200 else {}
        expect(
            st == 200 and dr.get("dry_run") is True and dr.get("results", [{}])[0].get("outcome") == "dry_run",
            f"remediate default dry_run failed: {body!r}",
        )
        st, _, _, body = raw_request(
            base_url,
            "POST",
            "/api/v1/remediate",
            headers=admin_hdr,
            body=json.dumps({"kind": "quarantine_task_log", "paths": [sample_paths["old_log"]], "dry_run": False, "compress": True}).encode(),
        )
        res = json.loads(body)["results"][0] if st == 200 else {}
        expect(st == 200 and res.get("ok") is True and res.get("item_id"), f"quarantine old log failed: {body!r}")
        if res.get("item_id"):
            st, _, _, body = raw_request(
                base_url,
                "POST",
                f"/api/v1/quarantine/{res['item_id']}/restore",
                headers=admin_hdr,
                body=b'{"dry_run":false}',
            )
            rr = json.loads(body) if st == 200 else {}
            expect(st == 200 and rr.get("ok") is True and rr.get("sha256_verified") is True, f"restore failed: {body!r}")

        # Settings: clear quota_cache_path via JSON null & reject sensitive root
        st, _, _, body = raw_request(
            base_url, "POST", "/api/v1/settings", headers=admin_hdr, body=b'{"quota_cache_path":null}'
        )
        expect(st == 200 and json.loads(body).get("settings", {}).get("quota_cache_path") is None, f"clear quota_cache_path: {body!r}")
        st, _, _, _ = raw_request(
            base_url, "POST", "/api/v1/settings", headers=admin_hdr, body=b'{"gemini_roots":["/etc"]}'
        )
        expect(st in (400, 403), f"sensitive gemini_root /etc returned {st}")
        st, _, _, _ = raw_request(
            base_url, "POST", "/api/v1/settings", headers=admin_hdr, body=b'{"sample_interval_sec":999}'
        )
        expect(st == 400, f"out-of-range sample_interval_sec returned {st}")

        # Non-finite JSON must be rejected
        st, _, _, _ = raw_request(
            base_url, "POST", "/api/v1/settings", headers=admin_hdr, body=b'{"rated_tbw":NaN}'
        )
        expect(st == 400, f"NaN JSON body returned {st}")

        # Cycle preflight + dry-run + PID 0 reject
        st, _, _, _ = raw_request(
            base_url, "POST", "/api/v1/cycle/preflight", headers=admin_hdr, body=b'{"pids":[0]}'
        )
        expect(st in (400, 422), f"cycle preflight pid=0 returned {st}")

        # Storage benchmark
        st, _, _, body = raw_request(
            base_url, "POST", "/api/v1/storage/action", headers=admin_hdr, body=b'{"action":"benchmark"}'
        )
        expect(st == 200 and len(json.loads(body).get("detail", {}).get("modes", [])) == 3, f"benchmark: {body[:200]!r}")

        # Workspace audit
        st, _, _, body = raw_request(
            base_url,
            "POST",
            "/api/v1/workspace/audit",
            headers=admin_hdr,
            body=json.dumps({"path": sample_paths["ws"]}).encode(),
        )
        expect(st == 200 and len(json.loads(body).get("unignored_dirs", [])) >= 2, f"workspace audit: {body[:200]!r}")

    # 17. Logout invalidates session
    st, _, _, _ = raw_request(
        base_url,
        "POST",
        "/api/v1/auth/logout",
        headers={"Content-Type": "application/json", "Cookie": f"{sk_name}={sk_val}", "X-CSRF-Token": sess_csrf},
        body=b"{}",
    )
    expect(st == 200, f"logout status={st}")
    st, _, _, _ = raw_request(base_url, "GET", "/api/v1/snapshot", headers={"Cookie": f"{sk_name}={sk_val}"})
    expect(st == 401, f"post-logout cookie returned {st}, expected 401")

    # 18. Optional login rate-limit check
    if check_rate_limit:
        got_429 = False
        for _ in range(12):
            st, _, _, _ = raw_request(
                base_url,
                "POST",
                "/api/v1/auth/login",
                headers={"Content-Type": "application/json", "X-CSRF-Token": pre_csrf, "Cookie": f"{ck_name}={ck_val}"},
                body=b'{"token":"bad"}',
            )
            if st == 429:
                got_429 = True
                break
        expect(got_429, "expected 429 on repeated failed logins")

    print(f"CONFORMANCE [{label}]: passed={passed} failed={len(failures)}")
    return failures


def check_cli_basics(label: str, cmd_prefix: list[str], cwd: Path, tmp: Path) -> list[str]:
    failures: list[str] = []
    checks_run = 0
    expected_ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("AGY_GUARD_")}
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"

    def record(ok: bool, msg: str) -> None:
        nonlocal checks_run
        checks_run += 1
        if not ok:
            failures.append(f"[{label}] {msg}")

    # version --json
    r = subprocess.run([*cmd_prefix, "version", "--json"], cwd=str(cwd), env=clean_env, capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        record(False, f"version --json exit={r.returncode} stderr={r.stderr[:160]!r}")
    else:
        info = json.loads(r.stdout)
        record(
            info.get("version") == expected_ver and info.get("schema_version") == "1.0.0",
            f"version --json mismatch: {info!r} expected version={expected_ver!r} schema=1.0.0",
        )

    # --version flag
    r = subprocess.run([*cmd_prefix, "--version"], cwd=str(cwd), env=clean_env, capture_output=True, text=True, timeout=15)
    record(r.returncode == 0 and expected_ver in r.stdout, f"--version exit={r.returncode} out={r.stdout[:120]!r} err={r.stderr[:120]!r}")

    # --require-token without token fails closed with exit 2
    r = subprocess.run([*cmd_prefix, "serve", "--memory", "--require-token"], cwd=str(cwd), env=clean_env, capture_output=True, text=True, timeout=15)
    record(r.returncode == 2, f"--require-token without token exited {r.returncode}, expected 2")

    # remote bind without --allow-remote fails closed with exit 2
    tok_env = {**clean_env, "AGY_GUARD_TOKEN": secrets.token_urlsafe(24)}
    r = subprocess.run([*cmd_prefix, "serve", "--memory", "--host", "0.0.0.0"], cwd=str(cwd), env=tok_env, capture_output=True, text=True, timeout=15)
    record(r.returncode == 2, f"remote bind without --allow-remote exited {r.returncode}, expected 2")

    # db verify-audit on nonexistent file exits 2 and does NOT create it
    missing_db = tmp / f"missing_{label}.db"
    r = subprocess.run([*cmd_prefix, "db", "verify-audit", "--db", str(missing_db)], cwd=str(cwd), env=clean_env, capture_output=True, text=True, timeout=15)
    record(r.returncode == 2 and not missing_db.exists(), f"db verify-audit missing exited {r.returncode} exists={missing_db.exists()}")

    cli_ok = checks_run - len(failures)
    print(f"CLI_BASICS [{label}]: passed={cli_ok} failed={len(failures)}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-url", default=None)
    parser.add_argument("--rust-url", default=None)
    parser.add_argument("--rust-bin", default=None)
    parser.add_argument("--admin-token", default=None)
    parser.add_argument("--viewer-token", default=None)
    parser.add_argument("--sample-root", default=None, help="Existing sample gemini tree path (for remote URLs)")
    parser.add_argument("--check-rate-limit", action="store_true")
    parser.add_argument("--skip-python", action="store_true")
    args = parser.parse_args(argv)

    admin_tok = args.admin_token or secrets.token_urlsafe(32)
    viewer_tok = args.viewer_token or secrets.token_urlsafe(32)
    tmp = Path(tempfile.mkdtemp(prefix="agy_guard_conf_"))
    procs: list[subprocess.Popen[bytes]] = []
    all_failures: list[str] = []

    try:
        sample = create_sample_gemini_tree(tmp / "gemini")
        db_sha_before = hashlib.sha256(sample["db_file"].read_bytes()).hexdigest()
        sample_map = {k: str(v) for k, v in sample.items()}
        shared_db = tmp / "shared.db"

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["AGY_GUARD_TOKEN"] = admin_tok
        env["AGY_GUARD_VIEWER_TOKEN"] = viewer_tok

        if not args.skip_python:
            if args.python_url:
                py_sample = None
                if args.sample_root:
                    sr = Path(args.sample_root)
                    py_sample = {
                        "old_log": str(sr / "antigravity/brain/conv-0001/.system_generated/tasks/task-1.log"),
                        "hot_log": str(sr / "antigravity/brain/conv-0001/.system_generated/tasks/task-2.log"),
                        "ws": str(sr / "workspace"),
                    }
                all_failures.extend(check_server("python", args.python_url, "python", admin_tok, viewer_tok, py_sample, args.check_rate_limit))
            else:
                all_failures.extend(check_cli_basics("python", [sys.executable, "-B", "-m", "agy_guard"], ROOT / "python", tmp))
                port = free_port()
                py_url = f"http://127.0.0.1:{port}"
                proc = subprocess.Popen(
                    [
                        sys.executable, "-B", "-m", "agy_guard", "serve",
                        "--host", "127.0.0.1", "--port", str(port),
                        "--db", str(shared_db),
                        "--gemini-root", str(sample["root"]),
                        "--workspace-root", str(sample["root"]),
                        "--sample-interval", "1",
                        "--no-initial-scan",
                        "--require-token",
                    ],
                    cwd=str(ROOT / "python"),
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                procs.append(proc)
                wait_healthy(py_url)
                all_failures.extend(check_server("python", py_url, "python", admin_tok, viewer_tok, sample_map, True))
                # Flush & stop cleanly so Rust can open the exact same SQLite DB!
                raw_request(py_url, "POST", "/api/v1/storage/action", headers={"Authorization": f"Bearer {admin_tok}", "Content-Type": "application/json"}, body=b'{"action":"flush"}')
                proc.terminate()
                proc.wait(timeout=10)
                procs.remove(proc)

                db_sha_after = hashlib.sha256(sample["db_file"].read_bytes()).hexdigest()
                if db_sha_before != db_sha_after:
                    all_failures.append("[python] inspected conversation DB SHA-256 changed!")
                else:
                    print("READONLY_INVARIANCE [python]: inspected DB SHA-256 unchanged")

        if args.rust_url:
            rs_sample = None
            if args.sample_root:
                sr = Path(args.sample_root)
                rs_sample = {
                    "old_log": str(sr / "antigravity/brain/conv-0001/.system_generated/tasks/task-1.log"),
                    "hot_log": str(sr / "antigravity/brain/conv-0001/.system_generated/tasks/task-2.log"),
                    "ws": str(sr / "workspace"),
                }
            all_failures.extend(check_server("rust", args.rust_url, "rust", admin_tok, viewer_tok, rs_sample, args.check_rate_limit))
        elif args.rust_bin:
            all_failures.extend(check_cli_basics("rust", [args.rust_bin], ROOT / "rust", tmp))
            # Re-age restored task-1.log and open the SAME shared_db created by Python!
            old_ts = time.time() - 3600
            if sample["old_log"].exists():
                os.utime(sample["old_log"], (old_ts, old_ts))
            port = free_port()
            rs_url = f"http://127.0.0.1:{port}"
            proc = subprocess.Popen(
                [
                    args.rust_bin, "serve",
                    "--host", "127.0.0.1", "--port", str(port),
                    "--web-dir", str(ROOT / "rust" / "dist"),
                    "--db", str(shared_db),
                    "--gemini-root", str(sample["root"]),
                    "--workspace-root", str(sample["root"]),
                    "--sample-interval", "1",
                    "--no-initial-scan",
                    "--require-token",
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(proc)
            wait_healthy(rs_url)
            all_failures.extend(check_server("rust", rs_url, "rust", admin_tok, viewer_tok, sample_map, True))
            proc.terminate()
            proc.wait(timeout=10)
            procs.remove(proc)

            db_sha_after_rs = hashlib.sha256(sample["db_file"].read_bytes()).hexdigest()
            if db_sha_after_rs != db_sha_before:
                all_failures.append(f"[rust] inspected DB SHA-256 changed: {db_sha_before} -> {db_sha_after_rs}")
            else:
                print("READONLY_INVARIANCE [rust]: inspected DB SHA-256 unchanged")

            # Verify Python can read & validate the audit chain after Rust appended to it!
            if shared_db.exists() and not args.skip_python:
                out = subprocess.check_output(
                    [sys.executable, "-B", "-m", "agy_guard", "db", "verify-audit", "--db", str(shared_db), "--json"],
                    cwd=str(ROOT / "python"),
                    env=env,
                    text=True,
                )
                ver = json.loads(out)
                if not ver.get("valid"):
                    all_failures.append(f"[interop] Python failed to verify Rust-appended audit chain: {ver}")
                else:
                    print(f"SQLITE_INTEROP_PASS: python->rust->python audit chain valid, entries={ver.get('checked_entries')}")

                # Fresh rust -> python SQLite interop
                rs_db = tmp / "rust_first.db"
                rs_port2 = free_port()
                rs_url2 = f"http://127.0.0.1:{rs_port2}"
                p2 = subprocess.Popen(
                    [
                        args.rust_bin, "serve",
                        "--host", "127.0.0.1", "--port", str(rs_port2),
                        "--web-dir", str(ROOT / "rust" / "dist"),
                        "--db", str(rs_db),
                        "--sample-interval", "1",
                        "--no-initial-scan",
                        "--require-token",
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                procs.append(p2)
                wait_healthy(rs_url2)
                raw_request(
                    rs_url2,
                    "POST",
                    "/api/v1/storage/action",
                    headers={"Authorization": f"Bearer {admin_tok}", "Content-Type": "application/json"},
                    body=b'{"action":"integrity_check"}',
                )
                p2.terminate()
                p2.wait(timeout=10)
                procs.remove(p2)
                out2 = subprocess.check_output(
                    [sys.executable, "-B", "-m", "agy_guard", "db", "verify-audit", "--db", str(rs_db), "--json"],
                    cwd=str(ROOT / "python"),
                    env=env,
                    text=True,
                )
                ver2 = json.loads(out2)
                if not ver2.get("valid") or ver2.get("checked_entries", 0) < 1:
                    all_failures.append(f"[interop] Python failed to verify fresh Rust-created DB: {ver2}")
                else:
                    print(f"SQLITE_INTEROP_PASS: rust->python audit chain valid, entries={ver2.get('checked_entries')}")
    finally:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:  # noqa: BLE001
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    if all_failures:
        for f in all_failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1
    print("CONFORMANCE_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
