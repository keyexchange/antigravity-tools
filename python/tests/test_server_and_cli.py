"""End-to-end HTTP, SSE, security, TLS, and CLI tests for agy-guard-py."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import queue
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agy_guard import cli, server
from agy_guard.auth import AuthManager, RateLimiter
from agy_guard.collector import TelemetryCollector
from agy_guard.config import default_settings
from agy_guard.scanner import AntigravityScanner
from agy_guard.store import GuardStore
from tests.conftest import StubPlatform, make_raw_process, make_raw_sample, make_real_sqlite_db


def _req(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], list[str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        scs = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
        return resp.status, hdrs, scs, data
    finally:
        conn.close()


def _make_env(tmp_path: Path, *, api_burst: int = 200, login_burst: int = 10, sse_hb: float = 0.1):
    groot = tmp_path / "gemini"
    tdir = groot / "antigravity" / "brain" / "c1" / ".system_generated" / "tasks"
    tdir.mkdir(parents=True)
    old_log = tdir / "task-1.log"
    old_log.write_bytes(b"logline\n" * 100)
    old_t = time.time() - 3600
    os.utime(old_log, (old_t, old_t))
    (groot / "antigravity" / "daemon").mkdir(parents=True)
    (groot / "antigravity" / "daemon" / "hub_5001.json").write_text(
        json.dumps({"pid": 5001, "httpPort": 1234, "httpsPort": 1235, "lsVersion": "2.40.0", "csrfToken": "NOPE"}),
        encoding="utf-8",
    )
    (groot / "antigravity" / "conversations").mkdir(parents=True)
    make_real_sqlite_db(groot / "antigravity" / "conversations" / "c1.db", page_size=32768)

    ws = tmp_path / "ws"
    (ws / "node_modules").mkdir(parents=True)

    web = tmp_path / "web"
    (web / "js").mkdir(parents=True)
    (web / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
    (web / "styles.css").write_text("body{}", encoding="utf-8")
    (web / "js" / "app.js").write_text("console.log(1);", encoding="utf-8")
    (web / "js" / "bad.exe").write_bytes(b"MZ")
    (web / ".hidden").write_text("no", encoding="utf-8")
    outside = tmp_path / "secret.js"
    outside.write_text("secret", encoding="utf-8")
    (web / "js" / "escape.js").symlink_to(outside)

    qdir = tmp_path / "q"
    store = GuardStore(memory_only=True)
    auth = AuthManager(admin_token="admin-tok", viewer_token="viewer-tok", token_source="env")
    procs = [make_raw_process(5001, name="agy", exe_path="/opt/agy")]
    plat = StubPlatform([make_raw_sample(processes=procs, free_pct=8.0)])
    col = TelemetryCollector(plat)
    sc = AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[])
    sent: list[tuple[int, int]] = []
    svc = server.GuardService(
        store=store,
        auth=auth,
        collector=col,
        scanner=sc,
        initial_settings=default_settings(
            gemini_roots=[str(groot)],
            workspace_roots=[str(ws)],
            quarantine_dir=str(qdir),
            sample_interval_sec=1,
            flush_interval_sec=10,
        ),
        web_dir=web,
        api_limiter=RateLimiter(per_min=6000, burst=api_burst, global_per_min=12000, global_burst=api_burst * 2),
        login_limiter=RateLimiter(per_min=600, burst=login_burst, global_per_min=1200, global_burst=login_burst * 2),
        sse_heartbeat_sec=sse_hb,
        kill_fn=lambda p, s: sent.append((p, s)),
        setpriority_fn=lambda *a: None,
        getpriority_fn=lambda *a: 0,
        pid_alive_fn=lambda _p: False,
        home_dir=str(tmp_path),
    )
    httpd = server.create_app(host="127.0.0.1", port=0, service=svc)
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    return httpd, svc, port, {"groot": groot, "old_log": old_log, "ws": ws, "web": web, "sent": sent}


def test_server_all_routes_and_security(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    httpd, svc, port, info = _make_env(tmp_path)
    adm = {"Authorization": "Bearer admin-tok", "Content-Type": "application/json"}
    vw = {"Authorization": "Bearer viewer-tok", "Content-Type": "application/json"}
    try:
        # Public + headers + HEAD + OPTIONS + 405 + malformed HTTP
        st, hdrs, _, body = _req(port, "GET", "/healthz")
        assert st == 200 and json.loads(body)["edition"] == "python"
        assert "server" not in hdrs
        assert hdrs["x-frame-options"] == "DENY"
        assert "unsafe-inline" not in hdrs["content-security-policy"]
        assert _req(port, "HEAD", "/healthz")[0] == 200
        assert _req(port, "HEAD", "/healthz")[3] == b""

        st, hdrs, _, _ = _req(port, "OPTIONS", "/api/v1/settings", headers={"Origin": f"http://127.0.0.1:{port}"})
        assert st == 204 and hdrs["access-control-allow-origin"] == f"http://127.0.0.1:{port}"
        assert "access-control-allow-credentials" not in hdrs
        assert hdrs["access-control-max-age"] == "600"
        assert _req(port, "OPTIONS", "/api/v1/settings", headers={"Origin": "https://evil.test"})[0] == 403
        # GET with bad Origin succeeds without echoing ACAO
        st, hdrs, _, _ = _req(port, "GET", "/healthz", headers={"Origin": "https://evil.test"})
        assert st == 200 and "access-control-allow-origin" not in hdrs

        for m in ("PUT", "DELETE", "PATCH", "TRACE", "PROPFIND"):
            st, hdrs, _, _ = _req(port, m, "/healthz")
            assert st == 405 and "GET" in hdrs["allow"]

        # Malformed HTTP request line -> 400 JSON
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"BADREQUEST\r\n\r\n")
            chunks = []
            while chunk := sock.recv(4096):
                chunks.append(chunk)
            resp_raw = b"".join(chunks)
            assert b"400" in resp_raw and b"bad_request" in resp_raw

        # Host check (forbidden, missing, duplicate)
        assert _req(port, "GET", "/healthz", headers={"Host": "evil.test"})[0] == 403
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"GET /healthz HTTP/1.1\r\n\r\n")
            assert b"403" in sock.recv(4096)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            assert b"400" in sock.recv(4096)

        # /api (without trailing slash) is routed as API, not SPA fallback
        assert _req(port, "GET", "/api")[0] == 401
        assert _req(port, "GET", "/api", headers=vw)[0] == 404

        # Static files, SPA fallback, traversal, dotfile, unknown ext, symlink escape
        assert _req(port, "GET", "/")[0] == 200
        assert _req(port, "GET", "/styles.css")[0] == 200
        assert _req(port, "GET", "/js/app.js")[0] == 200
        assert _req(port, "GET", "/dashboard")[0] == 200  # SPA fallback
        assert _req(port, "GET", "/other.txt")[0] == 404
        assert _req(port, "GET", "/js/bad.exe")[0] == 404
        assert _req(port, "GET", "/js/escape.js")[0] == 404
        assert _req(port, "GET", "/.hidden")[0] == 404
        assert _req(port, "GET", "/../../etc/passwd")[0] == 403
        assert _req(port, "GET", "/js/%5c..")[0] == 403

        # Auth status, CSRF, login, cookie POST, logout, query-token rejection
        assert _req(port, "GET", "/api/v1/snapshot")[0] == 401
        assert _req(port, "GET", "/api/v1/snapshot?token=admin-tok")[0] == 401
        assert json.loads(_req(port, "GET", "/api/v1/auth/status")[3])["authenticated"] is False
        assert _req(port, "POST", "/api/v1/auth/login", headers={"Content-Type": "application/json"}, body=b'{"token":"admin-tok"}')[0] == 403

        st, _, scs, body = _req(port, "GET", "/api/v1/auth/csrf")
        pre_csrf = json.loads(body)["csrf_token"]
        csrf_ck = scs[0].split(";", 1)[0]
        lh = {"Content-Type": "application/json", "X-CSRF-Token": pre_csrf, "Cookie": csrf_ck}
        assert _req(port, "POST", "/api/v1/auth/login", headers=lh, body=b"{}")[0] == 400
        assert _req(port, "POST", "/api/v1/auth/login", headers=lh, body=b'{"token":"wrong"}')[0] == 401
        assert _req(port, "POST", "/api/v1/auth/login", headers={"X-CSRF-Token": pre_csrf, "Cookie": csrf_ck}, body=b"")[0] == 415
        st, _, scs, body = _req(port, "POST", "/api/v1/auth/login", headers=lh, body=b'{"token":"admin-tok"}')
        assert st == 200
        sess_csrf = json.loads(body)["csrf_token"]
        sess_ck = scs[0].split(";", 1)[0]
        assert json.loads(_req(port, "GET", "/api/v1/auth/status", headers={"Cookie": sess_ck})[3])["csrf_token"] == sess_csrf
        assert _req(port, "POST", "/api/v1/auth/logout", headers={"Cookie": sess_ck})[0] == 403
        assert _req(port, "POST", "/api/v1/auth/logout", headers={"Cookie": sess_ck, "X-CSRF-Token": sess_csrf, "Content-Type": "text/plain"}, body=b"x")[0] == 415
        assert _req(port, "POST", "/api/v1/auth/logout", headers={"Cookie": sess_ck, "X-CSRF-Token": sess_csrf})[0] == 200
        assert _req(port, "GET", "/api/v1/snapshot", headers={"Cookie": sess_ck})[0] == 401

        # Body parsing errors: chunked, compound TE, invalid/negative/conflicting Content-Length, NaN/Infinity, 413, 415, empty, bad JSON, JSON list
        assert _req(port, "POST", "/api/v1/settings", headers={**adm, "Transfer-Encoding": "chunked"}, body=b"0\r\n\r\n")[0] == 411
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(f"POST /api/v1/settings HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer admin-tok\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".encode())
            assert b"400" in sock.recv(4096)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(f"POST /api/v1/settings HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer admin-tok\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{{}}".encode())
            assert b"400" in sock.recv(4096)
        for nonfinite in (b'{"rated_tbw":NaN}', b'{"rated_tbw":Infinity}', b'{"rated_tbw":-Infinity}'):
            assert _req(port, "POST", "/api/v1/settings", headers=adm, body=nonfinite)[0] == 400
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(f"POST /api/v1/settings HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer admin-tok\r\nContent-Length: abc\r\n\r\n".encode())
            assert b"400" in sock.recv(4096)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(f"POST /api/v1/settings HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer admin-tok\r\nContent-Length: -1\r\n\r\n".encode())
            assert b"400" in sock.recv(4096)
        assert _req(port, "POST", "/api/v1/settings", headers=adm, body=b"x" * 70000)[0] == 413
        assert _req(port, "POST", "/api/v1/settings", headers={"Authorization": "Bearer admin-tok", "Content-Type": "text/plain"}, body=b"{}")[0] == 415
        assert _req(port, "POST", "/api/v1/settings", headers=adm, body=b"")[0] == 400
        assert _req(port, "POST", "/api/v1/settings", headers=adm, body=b"{bad")[0] == 400
        assert _req(port, "POST", "/api/v1/settings", headers=adm, body=b"[]")[0] == 400
        # Raw POST with omitted Content-Length header on parameterless endpoint
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(f"POST /api/v1/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer viewer-tok\r\nConnection: close\r\n\r\n".encode())
            assert b"200 OK" in sock.recv(4096)

        # Missing Content-Length on parameterless POST; cold scan populates live daemon metrics via ensure_snapshot
        st_sc, _, _, sc_body = _req(port, "POST", "/api/v1/antigravity/scan", headers={"Authorization": "Bearer admin-tok"})
        assert st_sc == 200 and b"NOPE" not in sc_body
        sc_rep = json.loads(sc_body)
        assert sc_rep["daemons"][0]["elapsed_sec"] == 120
        assert sc_rep["daemons"][0]["phys_written_bytes"] == 2048
        assert sc_rep["daemons"][0]["footprint_bytes"] > 0

        # Viewer RBAC
        assert _req(port, "POST", "/api/v1/settings", headers=vw, body=b"{}")[0] == 403
        assert _req(port, "POST", "/api/v1/auth/logout", headers={"Authorization": "Bearer viewer-tok"})[0] == 200

        # All GET endpoints + bad query params
        for route in (
            "/metrics",
            "/api/v1/snapshot",
            "/api/v1/history?range=1h",
            "/api/v1/ssd",
            "/api/v1/processes?limit=10&orphans_only=true&order=asc",
            "/api/v1/processes/5001",
            "/api/v1/antigravity",
            "/api/v1/quarantine",
            "/api/v1/alerts?limit=50",
            "/api/v1/policies",
            "/api/v1/audit?limit=10&offset=0",
            "/api/v1/audit/verify",
            "/api/v1/storage",
            "/api/v1/settings",
        ):
            st, _, _, _ = _req(port, "GET", route, headers=vw)
            assert st == 200, route
        assert _req(port, "GET", "/api/v1/processes/99999", headers=vw)[0] == 404
        assert _req(port, "GET", "/api/v1/processes?limit=abc", headers=vw)[0] == 400
        assert _req(port, "GET", "/api/v1/processes?limit=9999", headers=vw)[0] == 400
        assert _req(port, "GET", "/api/v1/processes?orphans_only=maybe", headers=vw)[0] == 400
        assert _req(port, "GET", "/api/v1/processes?order=sideways", headers=vw)[0] == 400
        assert _req(port, "GET", "/api/v1/nope", headers=vw)[0] == 404

        st, hdrs, _, exp_b = _req(port, "GET", "/api/v1/export?format=json&redact=false", headers=vw)
        assert st == 200 and hdrs["x-report-sha256"] == hashlib.sha256(exp_b).hexdigest()

        # All POST endpoints (happy + validation errors)
        assert _req(port, "POST", "/api/v1/processes/5001/action", headers=adm, body=b'{"action":"term","dry_run":true}')[0] == 200
        assert _req(port, "POST", "/api/v1/processes/5001/action", headers=adm, body=b'{"action":"term","dry_run":"x"}')[0] == 400
        assert _req(port, "POST", "/api/v1/processes/5001/action", headers=adm, body=b'{"action":"term","reason":123}')[0] == 400
        assert _req(port, "POST", "/api/v1/processes/5001/action", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", "/api/v1/antigravity/scan", headers=adm, body=b'{"include_deep_sizes":"no"}')[0] == 400
        assert _req(port, "POST", "/api/v1/antigravity/scan", headers=adm, body=b"{bad")[0] == 400

        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=json.dumps({"path": str(info["old_log"]), "duration_ms": 200, "interval_ms": 100}).encode())[0] == 200
        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=b'{"path":"/etc/passwd"}')[0] == 403
        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=json.dumps({"path": str(info["groot"] / "no.log")}).encode())[0] == 404
        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=b'{"path":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=b'{"path":"a","duration_ms":true}')[0] == 400
        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=b'{"path":"a","interval_ms":"x"}')[0] == 400
        assert _req(port, "POST", "/api/v1/antigravity/probe-log", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", "/api/v1/workspace/audit", headers=adm, body=json.dumps({"path": str(info["ws"])}).encode())[0] == 200
        assert _req(port, "POST", "/api/v1/workspace/audit", headers=adm, body=b'{"path":""}')[0] == 400
        assert _req(port, "POST", "/api/v1/workspace/audit", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", "/api/v1/workspace/apply-exclusions", headers=adm, body=json.dumps({"path": str(info["ws"]), "target": "antigravityignore"}).encode())[0] == 200
        assert _req(port, "POST", "/api/v1/workspace/apply-exclusions", headers=adm, body=b'{"path":"","target":"x"}')[0] == 400
        assert _req(port, "POST", "/api/v1/workspace/apply-exclusions", headers=adm, body=b'{"path":"a","target":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/workspace/apply-exclusions", headers=adm, body=b'{"path":"a","target":"x","dry_run":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/workspace/apply-exclusions", headers=adm, body=b"")[0] == 400

        st, _, _, rb = _req(port, "POST", "/api/v1/remediate", headers=adm, body=json.dumps({"kind": "quarantine_task_log", "paths": [str(info["old_log"])], "dry_run": False}).encode())
        assert st == 200
        qid = json.loads(rb)["results"][0]["item_id"]
        assert _req(port, "POST", "/api/v1/remediate", headers=adm, body=b'{"kind":1,"paths":["a"]}')[0] == 400
        assert _req(port, "POST", "/api/v1/remediate", headers=adm, body=b'{"kind":"x","paths":[]}')[0] == 400
        assert _req(port, "POST", "/api/v1/remediate", headers=adm, body=b'{"kind":"x","paths":["a"],"compress":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/remediate", headers=adm, body=b'{"kind":"x","paths":["a"],"reason":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/remediate", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", f"/api/v1/quarantine/{qid}/restore", headers=adm, body=b'{"dry_run":"x"}')[0] == 400
        assert _req(port, "POST", f"/api/v1/quarantine/{qid}/restore", headers=adm, body=b"{bad")[0] == 400
        assert _req(port, "POST", f"/api/v1/quarantine/{qid}/restore", headers={"Authorization": "Bearer admin-tok"})[0] == 200
        assert _req(port, "POST", "/api/v1/quarantine/q-missing/restore", headers={"Authorization": "Bearer admin-tok"})[0] == 404

        # Restore root scoping: task_log cannot restore into workspace_roots; workspace_backup uses workspace_roots
        qdir = Path(svc.get_settings()["quarantine_dir"])
        bak_file = qdir / "scope.bak"
        bak_file.write_bytes(b"data")
        bak_sha = hashlib.sha256(b"data").hexdigest()
        svc.store.add_quarantine_item(
            item_id="q-cross", item_kind="task_log", original_path=str(info["ws"] / "injected.log"),
            archive_path=str(bak_file), original_bytes=4, archive_bytes=4, sha256_hex=bak_sha, compressed=False, reason="r",
        )
        assert _req(port, "POST", "/api/v1/quarantine/q-cross/restore", headers={"Authorization": "Bearer admin-tok"})[0] == 403
        svc.store.add_quarantine_item(
            item_id="q-wsbak", item_kind="workspace_backup", original_path=str(info["ws"] / "restored.ignore"),
            archive_path=str(bak_file), original_bytes=4, archive_bytes=4, sha256_hex=bak_sha, compressed=False, reason="r",
        )
        assert _req(port, "POST", "/api/v1/quarantine/q-wsbak/restore", headers={"Authorization": "Bearer admin-tok"})[0] == 200
        assert (info["ws"] / "restored.ignore").read_bytes() == b"data"

        assert _req(port, "POST", "/api/v1/cycle/preflight", headers=adm, body=b'{"pids":[5001]}')[0] == 200
        assert _req(port, "POST", "/api/v1/cycle/preflight", headers=adm, body=b'{"pids":[]}')[0] == 400
        assert _req(port, "POST", "/api/v1/cycle/preflight", headers=adm, body=b'{"pids":[true]}')[0] == 400
        assert _req(port, "POST", "/api/v1/cycle/preflight", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", "/api/v1/cycle/execute", headers=adm, body=b'{"pids":[5001],"dry_run":true}')[0] == 200
        assert _req(port, "POST", "/api/v1/cycle/execute", headers=adm, body=b'{"pids":[5001],"dry_run":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/cycle/execute", headers=adm, body=b'{"pids":[5001],"reason":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/cycle/execute", headers=adm, body=b"")[0] == 400

        alerts = json.loads(_req(port, "GET", "/api/v1/alerts", headers=vw)[3])["alerts"]
        assert len(alerts) >= 1  # disk_free_pct = 8% triggered on sample_once!
        aid = alerts[0]["alert_id"]
        assert _req(port, "POST", f"/api/v1/alerts/{aid}/state", headers=adm, body=b'{"state":"acknowledged"}')[0] == 200
        assert _req(port, "POST", "/api/v1/alerts/bad$id/state", headers=adm, body=b'{"state":"open"}')[0] == 400
        assert _req(port, "POST", f"/api/v1/alerts/{aid}/state", headers=adm, body=b'{"state":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/alerts/missing/state", headers=adm, body=b'{"state":"open"}')[0] == 404
        assert _req(port, "POST", f"/api/v1/alerts/{aid}/state", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", "/api/v1/policies", headers=adm, body=b'{"guard_mode":"dry_run","meeting_guard":true,"policies":[{"rule_id":"cpu_total_pct","warn_threshold":70}]}')[0] == 200
        assert _req(port, "POST", "/api/v1/policies", headers=adm, body=b'{"guard_mode":"bad"}')[0] == 400
        assert _req(port, "POST", "/api/v1/policies", headers=adm, body=b'{"meeting_guard":1}')[0] == 400
        assert _req(port, "POST", "/api/v1/policies", headers=adm, body=b'{"policies":"no"}')[0] == 400
        assert _req(port, "POST", "/api/v1/policies", headers=adm, body=b"")[0] == 400

        for act in ("flush", "compact", "integrity_check", "benchmark"):
            assert _req(port, "POST", "/api/v1/storage/action", headers=adm, body=json.dumps({"action": act}).encode())[0] == 200
        assert _req(port, "POST", "/api/v1/storage/action", headers=adm, body=b'{"action":"drop"}')[0] == 400
        assert _req(port, "POST", "/api/v1/storage/action", headers=adm, body=b"")[0] == 400

        assert _req(port, "POST", "/api/v1/settings", headers=adm, body=b'{"rated_tbw":600}')[0] == 200
        assert _req(port, "POST", "/api/v1/nope", headers=adm, body=b"{}")[0] == 404

        # SSE HEAD + GET (initial snapshot + heartbeat + broadcast + stop)
        assert _req(port, "HEAD", "/api/v1/stream", headers=vw)[0] == 200
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/v1/stream", headers={"Authorization": "Bearer viewer-tok"})
        resp = conn.getresponse()
        assert resp.status == 200
        buf = bytearray()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and b"event: heartbeat" not in buf:
            buf.extend(resp.fp.readline(65536))
        assert b"event: snapshot" in buf and b"event: heartbeat" in buf
        svc.broadcast_sse("alert", {"id": "a1"})
        while time.monotonic() < deadline and b"event: alert" not in buf:
            buf.extend(resp.fp.readline(65536))
        assert b"event: alert" in buf
        resp.close()
        conn.close()
        # Trigger BrokenPipeError on closed SSE client (first write gets RST, second raises)
        disc_deadline = time.monotonic() + 2.0
        while time.monotonic() < disc_deadline and svc._subscribers:
            svc.broadcast_sse("heartbeat", {"pad": "x" * 1024})
            time.sleep(0.02)
        assert not svc._subscribers

        # SSE queue overflow branch (including racing queue)
        full_q = svc.subscribe_sse()
        for i in range(20):
            svc.broadcast_sse("snapshot", {"i": i})
        assert full_q.full()
        class _AlwaysFull:
            def put_nowait(self, _x):
                raise queue.Full
            def get_nowait(self):
                raise queue.Empty
        svc._subscribers.append(_AlwaysFull())  # type: ignore[arg-type]
        svc.broadcast_sse("snapshot", {"x": 1})

        # Automatic flush path in sample_once + background threads + exception swallowing
        svc.store._last_flush_ms = 0
        svc.sample_once()

        # Generic 500 error without leaking internals + BrokenPipeError/ConnectionResetError handled cleanly
        monkeypatch.setattr(svc.store, "list_quarantine_items", lambda: (_ for _ in ()).throw(RuntimeError("SQLITE_SECRET")))
        st, _, _, b500 = _req(port, "GET", "/api/v1/quarantine", headers=vw)
        assert st == 500 and b"SQLITE_SECRET" not in b500
        monkeypatch.setattr(svc, "update_settings", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("SECRET_POST")))
        st, _, _, b500p = _req(port, "POST", "/api/v1/settings", headers=adm, body=b'{"rated_tbw":500}')
        assert st == 500 and b"SECRET_POST" not in b500p
        monkeypatch.setattr(svc.store, "list_quarantine_items", lambda: (_ for _ in ()).throw(BrokenPipeError()))
        with pytest.raises(http.client.RemoteDisconnected):
            _req(port, "GET", "/api/v1/quarantine", headers=vw)
        monkeypatch.setattr(svc, "update_settings", lambda *a, **kw: (_ for _ in ()).throw(ConnectionResetError()))
        with pytest.raises(http.client.RemoteDisconnected):
            _req(port, "POST", "/api/v1/settings", headers=adm, body=b'{"rated_tbw":500}')
        monkeypatch.undo()

        # Also cover ensure_snapshot double-checked lock returning an already-populated snapshot
        calls_snap = iter([None, {"sample_seq": 99}])
        monkeypatch.setattr(svc.collector, "get_latest_snapshot", lambda: next(calls_snap))
        assert svc.ensure_snapshot() == {"sample_seq": 99}
        monkeypatch.undo()

        # SSE capacity limit (64) returns 503
        extra_subs = []
        while (sq := svc.subscribe_sse()) is not None:
            extra_subs.append(sq)
        assert len(svc._subscribers) == 64
        assert _req(port, "GET", "/api/v1/stream", headers=vw)[0] == 503
        for sq in extra_subs:
            svc.unsubscribe_sse(sq)

        # Open one SSE stream to test _SSE_STOP on svc.stop() (and full_q receives _SSE_STOP by dropping oldest)
        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn2.request("GET", "/api/v1/stream", headers={"Authorization": "Bearer viewer-tok"})
        resp2 = conn2.getresponse()
        resp2.fp.readline(65536)
        # Start/stop background threads with exception branches
        monkeypatch.setattr(svc, "sample_once", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        monkeypatch.setattr(svc, "run_scan", lambda **kw: (_ for _ in ()).throw(RuntimeError("boom")))
        svc.start(run_initial_scan=True, start_sampler=True)
        time.sleep(0.05)
        svc.stop()
        assert svc.subscribe_sse() is None
        drained = []
        while not full_q.empty():
            drained.append(full_q.get_nowait())
        assert drained[-1] is server._SSE_STOP
        resp2.close()
        conn2.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        svc.stop()


def test_server_rate_limits_ipv6_and_tls(tmp_path: Path) -> None:
    httpd, svc, port, _ = _make_env(tmp_path, api_burst=2, login_burst=1)
    try:
        # OPTIONS preflight does NOT consume api_limiter tokens
        for _ in range(5):
            assert _req(port, "OPTIONS", "/api/v1/settings", headers={"Origin": f"http://127.0.0.1:{port}"})[0] == 204
        assert _req(port, "GET", "/api/v1/auth/status")[0] == 200
        assert _req(port, "GET", "/api/v1/auth/status")[0] == 200
        st, hdrs, _, _ = _req(port, "GET", "/api/v1/auth/status")
        assert st == 429 and "retry-after" in hdrs

        assert _req(port, "POST", "/api/v1/auth/login", body=b"{}")[0] == 403
        st, hdrs, _, _ = _req(port, "POST", "/api/v1/auth/login", body=b"{}")
        assert st == 429 and "retry-after" in hdrs
    finally:
        httpd.shutdown()
        httpd.server_close()
        svc.stop()

    # GET /api/v1/auth/status does not extend session idle timeout + snapshot immutability + stop() retention
    clock_ms = [1_000_000]
    st_idle = GuardStore(memory_only=True)
    auth_idle = AuthManager(admin_token="adm", session_ttl_sec=600, session_idle_sec=5, clock_ms_fn=lambda: clock_ms[0])
    col_idle = TelemetryCollector(StubPlatform([make_raw_sample(free_pct=8.0)]))
    captured_raw: list[dict[str, Any]] = []
    orig_collect = col_idle.collect

    def _spy_collect(**kw):
        res = orig_collect(**kw)
        captured_raw.append(res[0])
        return res

    col_idle.collect = _spy_collect  # type: ignore[method-assign]
    svc_idle = server.GuardService(
        store=st_idle,
        auth=auth_idle,
        collector=col_idle,
        scanner=AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[]),
        initial_settings={**default_settings(), "retention_1m_days": 2, "retention_1h_days": 14, "retention_1d_days": 60},
    )
    returned_snap = svc_idle.sample_once()
    assert returned_snap is not captured_raw[0]
    assert captured_raw[0]["alerts_summary"]["open_count"] == 0
    assert returned_snap["alerts_summary"]["open_count"] >= 1
    assert col_idle.get_latest_snapshot() is returned_snap

    srv_idle = server.create_app(host="127.0.0.1", port=0, service=svc_idle)
    th_idle = threading.Thread(target=srv_idle.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th_idle.start()
    close_calls: list[dict[str, Any]] = []
    orig_close = st_idle.close
    st_idle.close = lambda **kw: (close_calls.append(kw), orig_close(**kw))[1]  # type: ignore[method-assign]
    try:
        _, sc_hdr = auth_idle.create_session_cookie("admin")
        ck = sc_hdr.split(";", 1)[0]
        p_idle = srv_idle.server_address[1]
        clock_ms[0] += 3000
        assert json.loads(_req(p_idle, "GET", "/api/v1/auth/status", headers={"Cookie": ck})[3])["authenticated"] is True
        clock_ms[0] += 2500  # 5.5s since creation -> must be expired
        assert json.loads(_req(p_idle, "GET", "/api/v1/auth/status", headers={"Cookie": ck})[3])["authenticated"] is False
    finally:
        srv_idle.shutdown()
        srv_idle.server_close()
        svc_idle.stop()
    assert close_calls[0]["retention_1m_days"] == 2
    assert close_calls[0]["retention_1h_days"] == 14
    assert close_calls[0]["retention_1d_days"] == 60

    # IPv6 loopback
    st_v6 = GuardStore(memory_only=True)
    svc_v6 = server.GuardService(store=st_v6, auth=AuthManager(admin_token="t"), collector=TelemetryCollector(StubPlatform()), scanner=AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[]), bind_host="::1")
    srv_v6 = server.create_app(host="::1", port=0, service=svc_v6)
    assert srv_v6.address_family == socket.AF_INET6
    srv_v6.server_close()
    svc_v6.stop()

    # TLS 1.2+ + HSTS (using openssl if available, else skip cert generation)
    openssl = shutil.which("openssl")
    if openssl:
        cert = tmp_path / "cert.pem"
        key = tmp_path / "key.pem"
        subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "1",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            ],
            check=True, capture_output=True,
        )
        st_tls = GuardStore(memory_only=True)
        svc_tls = server.GuardService(store=st_tls, auth=AuthManager(admin_token="t", tls_enabled=True), collector=TelemetryCollector(StubPlatform()), scanner=AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[]))
        # Bad TLS cert closes the bound server socket cleanly
        closed_sockets: list[int] = []
        orig_srv_close = server.GuardHTTPServer.server_close
        def _spy_close(self):
            closed_sockets.append(1)
            return orig_srv_close(self)
        server.GuardHTTPServer.server_close = _spy_close  # type: ignore[method-assign]
        try:
            with pytest.raises(OSError):
                server.create_app(host="127.0.0.1", port=0, service=svc_tls, tls_cert=str(tmp_path / "missing.pem"), tls_key=str(key))
        finally:
            server.GuardHTTPServer.server_close = orig_srv_close  # type: ignore[method-assign]
        assert len(closed_sockets) == 1

        srv_tls = server.create_app(host="127.0.0.1", port=0, service=svc_tls, tls_cert=str(cert), tls_key=str(key))
        assert srv_tls.socket.do_handshake_on_connect is False
        th = threading.Thread(target=srv_tls.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            tls_port = srv_tls.server_address[1]
            # Plaintext client causes handshake failure in worker thread without killing/blocking server
            with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw_sock:
                raw_sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                try:
                    raw_sock.recv(1024)
                except OSError:
                    pass
            ctx = ssl.create_default_context(cafile=str(cert))
            conn = http.client.HTTPSConnection("127.0.0.1", tls_port, context=ctx, timeout=5)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            assert resp.status == 200
            assert "max-age=31536000" in (resp.getheader("Strict-Transport-Security") or "")
            assert resp.getheader("Server") is None
            resp.close()
            conn.close()
            # http:// Origin rejected against TLS server
            conn_o = http.client.HTTPSConnection("127.0.0.1", tls_port, context=ctx, timeout=5)
            conn_o.request("OPTIONS", "/api/v1/settings", headers={"Origin": f"http://127.0.0.1:{tls_port}"})
            resp_o = conn_o.getresponse()
            assert resp_o.status == 403
            resp_o.close()
            conn_o.close()
        finally:
            srv_tls.shutdown()
            srv_tls.server_close()
            svc_tls.stop()


def test_cli_all_subcommands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    groot = tmp_path / "gemini"
    tdir = groot / "antigravity" / "brain" / "c1" / ".system_generated" / "tasks"
    tdir.mkdir(parents=True)
    log = tdir / "task-1.log"
    log.write_bytes(b"abc\n" * 50)
    old_t = time.time() - 3600
    os.utime(log, (old_t, old_t))
    ws = tmp_path / "ws"
    (ws / "node_modules").mkdir(parents=True)
    db = tmp_path / "cli.db"

    monkeypatch.setenv("AGY_GUARD_RATE_LIMIT", "bad")
    assert cli._env_int("AGY_GUARD_RATE_LIMIT", 42) == 42
    monkeypatch.setenv("AGY_GUARD_RATE_LIMIT", "99")
    assert cli._env_int("AGY_GUARD_RATE_LIMIT", 42) == 99
    monkeypatch.delenv("AGY_GUARD_RATE_LIMIT")
    assert cli._env_int("AGY_GUARD_RATE_LIMIT", 42) == 42

    # version + --version / -V
    assert cli.main(["version"]) == 0
    assert cli.main(["version", "--json"]) == 0
    capsys.readouterr()
    for flag in ("--version", "-V"):
        with pytest.raises(SystemExit) as exc_info:
            cli.main([flag])
        assert exc_info.value.code == 0
        assert capsys.readouterr().out.strip() == f"agy-guard {cli.VERSION} (python)"

    # Stub TelemetryCollector and AntigravityScanner for deterministic fast CLI tests
    sample_box = [make_raw_sample()]
    monkeypatch.setattr(cli, "TelemetryCollector", lambda: TelemetryCollector(StubPlatform([sample_box[0]])))
    monkeypatch.setattr(cli, "AntigravityScanner", lambda: AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[]))
    monkeypatch.setattr(cli, "default_gemini_roots", lambda: [str(groot)])
    monkeypatch.setattr(cli, "default_db_path", lambda: str(db))
    monkeypatch.setattr(cli, "default_quarantine_dir", lambda: str(tmp_path / "def_q"))

    # check: healthy (0), watch (1), degraded/critical (2)
    assert cli.main(["check", "--gemini-root", str(groot)]) == 0
    assert cli.main(["check", "--json", "--gemini-root", str(groot)]) == 0
    sample_box[0] = make_raw_sample(free_pct=15.0, smart_overrides={"percentage_used": 25})  # -18 -> 82 watch
    assert cli.main(["check", "--gemini-root", str(groot)]) == 1
    sample_box[0] = make_raw_sample(free_pct=5.0, smart_overrides={"critical_warning": 1})  # -53 -> 47 degraded
    assert cli.main(["check", "--gemini-root", str(groot)]) == 2

    # smart (available & unavailable)
    assert cli.main(["smart"]) == 0
    assert cli.main(["smart", "--json"]) == 0
    sample_box[0] = make_raw_sample(smart_available=False)
    assert cli.main(["smart"]) == 0

    # scan (also verifies live daemon metrics populated from collector)
    (groot / "antigravity" / "daemon").mkdir(parents=True)
    (groot / "antigravity" / "daemon" / "hub_5001.json").write_text(
        json.dumps({"pid": 5001, "httpPort": 1111, "httpsPort": 1112, "lsVersion": "2.40.1", "csrfToken": "HIDDEN"}),
        encoding="utf-8",
    )
    assert cli.main(["scan", "--gemini-root", str(groot)]) == 0
    capsys.readouterr()
    assert cli.main(["scan", "--json", "--gemini-root", str(groot), "--deep"]) == 0
    scan_out = capsys.readouterr().out
    assert "HIDDEN" not in scan_out
    scan_doc = json.loads(scan_out)
    assert scan_doc["daemons"][0]["elapsed_sec"] == 120
    assert scan_doc["daemons"][0]["phys_written_bytes"] == 2048

    # probe-log (supports extend + nargs="+")
    assert cli.main(["probe-log", str(log), "--gemini-root", str(tmp_path / "other"), str(groot), "--duration-ms", "200", "--interval-ms", "100"]) == 0
    assert cli.main(["probe-log", str(log), "--gemini-root", str(groot), "--duration-ms", "200", "--interval-ms", "100", "--json"]) == 0
    assert cli.main(["probe-log", "/etc/passwd", "--gemini-root", str(groot)]) == 2

    # audit-workspace (with --db so backup is logged and restorable)
    assert cli.main(["audit-workspace", str(ws)]) == 0
    assert cli.main(["audit-workspace", str(ws), "--json"]) == 0
    (ws / ".antigravityignore").write_text("keep_me\n", encoding="utf-8")
    ws_db = tmp_path / "ws_state" / "ws.db"
    assert cli.main(["audit-workspace", str(ws), "--apply", "antigravityignore", "--db", str(ws_db)]) == 0
    chk_st = GuardStore(str(ws_db))
    try:
        q_items = chk_st.list_quarantine_items()
        assert len(q_items) == 1 and q_items[0]["item_kind"] == "workspace_backup"
    finally:
        chk_st.close()
    assert cli.main(["audit-workspace", str(tmp_path / "missing_ws"), "--apply", "geminiignore", "--db", str(ws_db)]) == 2

    # db: missing DB must fail with exit 2 and NOT create DB or parent dirs
    missing_db = tmp_path / "no_such_dir" / "absent.db"
    for act in ("stats", "verify-audit", "compact", "integrity"):
        assert cli.main(["db", act, "--db", str(missing_db)]) == 2
        assert not missing_db.parent.exists()

    # db (all 5 actions)
    for act in ("migrate", "stats", "verify-audit", "compact", "integrity"):
        assert cli.main(["db", act, "--db", str(db)]) == 0
    assert cli.main(["db", "verify-audit", "--db", str(db), "--json"]) == 0

    # doctor (with existing db and missing db)
    assert cli.main(["doctor", "--db", str(db), "--gemini-root", str(groot)]) == 0
    assert cli.main(["doctor", "--json", "--db", str(tmp_path / "new.db"), "--gemini-root", str(groot)]) == 0

    # remediate (dry-run + json + apply)
    assert cli.main(["remediate", "--kind", "quarantine_task_log", "--path", str(log), "--gemini-root", str(groot)]) == 0
    assert cli.main(["remediate", "--kind", "quarantine_task_log", "--path", str(log), "--gemini-root", str(groot), "--db", str(db), "--apply", "--json"]) == 0
    assert cli.main(["remediate", "--kind", "quarantine_task_log", "--path", str(log), "--gemini-root", str(groot)]) == 1

    # export (stdout + --out redacted + --no-redact 0o600 in new parent dir + default_db_path + OSError -> 2)
    assert cli.main(["export", "--format", "markdown", "--db", str(db)]) == 0
    out_file = tmp_path / "nested" / "rep.json"
    assert cli.main(["export", "--format", "json", "--no-redact", "--out", str(out_file)]) == 0
    assert out_file.is_file() and stat.S_IMODE(os.stat(out_file).st_mode) == 0o600
    exp_doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert exp_doc["storage"]["memory_only"] is False  # picked up default_db_path()
    assert exp_doc["antigravity"]["daemons"][0]["elapsed_sec"] == 120  # collected before scan
    out_red = tmp_path / "nested" / "rep.csv"
    assert cli.main(["export", "--format", "csv", "--out", str(out_red)]) == 0
    assert out_red.is_file()
    assert cli.main(["export", "--format", "csv", "--out", str(tmp_path / "nested")]) == 2

    # bench-storage
    assert cli.main(["bench-storage", "--samples", "20"]) == 0
    assert cli.main(["bench-storage", "--samples", "20", "--json"]) == 0

    # serve: invalid bind / port / intervals / rate limits -> 2
    monkeypatch.delenv("AGY_GUARD_TOKEN", raising=False)
    monkeypatch.delenv("AGY_GUARD_ENV", raising=False)
    for bad_args in (
        ["--host", "0.0.0.0"],
        ["--port", "-1"],
        ["--port", "65536"],
        ["--sample-interval", "0"],
        ["--sample-interval", "61"],
        ["--flush-interval", "9"],
        ["--flush-interval", "86401"],
        ["--rate-limit", "0"],
        ["--login-rate-limit", "0"],
    ):
        assert cli.main(["serve", "--memory", *bad_args]) == 2, bad_args

    # Host formatting helper (hostname, IPv4/IPv6 unspecified, IPv6 bracketed)
    assert cli._format_url_host("localhost", map_unspecified=True) == "localhost"
    assert cli._format_url_host("0.0.0.0", map_unspecified=True) == "127.0.0.1"
    assert cli._format_url_host("::", map_unspecified=True) == "[::1]"
    assert cli._format_url_host("::1", map_unspecified=False) == "[::1]"

    # serve: OSError/SSLError from create_app returns exit 2 and closes store cleanly
    created_stores: list[GuardStore] = []
    real_store_cls = cli.GuardStore
    def _track_store(*a, **kw):
        s = real_store_cls(*a, **kw)
        created_stores.append(s)
        return s
    monkeypatch.setattr(cli, "GuardStore", _track_store)
    monkeypatch.setattr(cli, "create_app", lambda **kw: (_ for _ in ()).throw(ssl.SSLError("bad cert")))
    assert cli.main(["serve", "--memory", "--port", "0"]) == 2
    assert created_stores[-1]._closed is True
    monkeypatch.setattr(cli, "create_app", server.create_app)

    opened: list[str] = []
    timers: list[Any] = []
    monkeypatch.setattr(cli.webbrowser, "open", lambda u: opened.append(u))

    class _FakeTimer:
        def __init__(self, interval, fn, args=()):
            self.interval = interval
            self.fn = fn
            self.args = args
            self.daemon = False
            self.cancelled = False
            timers.append(self)

        def start(self):
            self.fn(*self.args)

        def cancel(self):
            self.cancelled = True

    monkeypatch.setattr(cli.threading, "Timer", _FakeTimer)
    captured_handlers: list[Any] = []
    real_signal = cli.signal.signal
    orig_term = signal.getsignal(signal.SIGTERM)
    orig_int = signal.getsignal(signal.SIGINT)
    def _sig(signum, handler):
        if signum == cli.signal.SIGTERM and callable(handler):
            captured_handlers.append(handler)
        return real_signal(signum, handler)
    monkeypatch.setattr(cli.signal, "signal", _sig)

    seen_services: list[server.GuardService] = []
    def _fake_serve_forever(self, poll_interval=0.25):
        seen_services.append(self.service)
        # Invoke the registered SIGTERM handler to cover it, then raise KeyboardInterrupt
        if captured_handlers:
            captured_handlers[-1](cli.signal.SIGTERM, None)
        raise KeyboardInterrupt

    monkeypatch.setattr(server.GuardHTTPServer, "serve_forever", _fake_serve_forever)
    monkeypatch.setattr(server.GuardHTTPServer, "shutdown", lambda self: None)
    monkeypatch.setattr(server.GuardService, "start", lambda self, **kw: None)
    capsys.readouterr()
    rc = cli.main([
        "serve", "--host", "[::1]", "--port", "0", "--memory", "--no-initial-scan", "--open",
        "--rate-limit", "200", "--login-rate-limit", "3",
        "--allowed-hosts", "a.local, b.local", "c.local",
        "--allowed-hosts", "d.local",
        "--allowed-origins", "https://a.local,https://b.local", "https://c.local",
    ])
    assert rc == 0 and len(opened) == 1 and opened[0].startswith("http://[::1]:")
    assert timers[0].daemon is True and timers[0].interval == 0.15 and timers[0].cancelled is True
    assert seen_services[0].bind_host == "::1"
    assert seen_services[0].allowed_hosts == ("a.local", "b.local", "c.local", "d.local")
    assert seen_services[0].allowed_origins == ("https://a.local", "https://b.local", "https://c.local")
    assert signal.getsignal(signal.SIGTERM) == orig_term
    assert signal.getsignal(signal.SIGINT) == orig_int
    err = capsys.readouterr().err
    assert "Ephemeral admin token" in err and "http://[::1]:" in err
