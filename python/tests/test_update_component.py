"""Tests for server-side allow-listed component updater and HTTP endpoint.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from agy_guard.auth import AuthManager
from agy_guard.collector import TelemetryCollector
from agy_guard.guardrails import (
    _is_safe_executable,
    default_run_updater,
    sanitize_update_output,
    update_component,
)
from agy_guard.scanner import AntigravityScanner
from agy_guard.server import GuardService, create_app
from agy_guard.store import GuardStore

from conftest import StubPlatform, make_raw_sample


def _make_exec(path: Path, mode: int = 0o755) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(path, mode)
    return str(path)


def _make_report(
    versions: list[dict[str, Any]] | None = None,
    daemons: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "scan_id": "scan-1",
        "versions": versions or [],
        "daemons": daemons or [],
    }


def test_is_safe_executable_and_sanitize(tmp_path: Path) -> None:
    missing = str(tmp_path / "nope")
    assert _is_safe_executable(missing) is False

    non_exec = tmp_path / "plain"
    non_exec.write_text("hi", encoding="utf-8")
    os.chmod(non_exec, 0o644)
    assert _is_safe_executable(str(non_exec)) is False

    ww = _make_exec(tmp_path / "world", mode=0o777)
    assert (os.stat(ww).st_mode & stat.S_IWOTH) != 0
    assert _is_safe_executable(ww) is False

    ok_bin = _make_exec(tmp_path / "ok", mode=0o755)
    assert _is_safe_executable(ok_bin) is True
    assert _is_safe_executable(ok_bin, euid=0) is (os.stat(ok_bin).st_uid == 0)
    assert _is_safe_executable(ok_bin, euid=65534) is False

    # ANSI stripping and secret redaction
    raw = "\x1b[32mUpdating\x1b[0m --token supersecret123\nAuthorization: Bearer tok_xyz\n"
    cleaned = sanitize_update_output(raw)
    assert "\x1b[" not in cleaned
    assert "supersecret123" not in cleaned
    assert "tok_xyz" not in cleaned
    assert "Updating" in cleaned

    # 16 KiB truncation
    huge = "A" * (20 * 1024)
    clipped = sanitize_update_output(huge)
    assert clipped.endswith("\n... [truncated]")
    assert len(clipped.encode("utf-8")) < 17 * 1024


def test_default_run_updater_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGY_GUARD_ADMIN_TOKEN", "must-not-leak")
    monkeypatch.setenv("USER", "tester")
    code, out, timed_out = default_run_updater(
        [sys.executable, "-c", "import os; print('LEAK=' + os.environ.get('AGY_GUARD_ADMIN_TOKEN', 'NONE'))"],
        timeout_sec=5.0,
        home_dir=str(tmp_path),
    )
    assert code == 0 and timed_out is False and "LEAK=NONE" in out

    code_t, _, timed_out_t = default_run_updater(
        [sys.executable, "-c", "import time; time.sleep(2)"],
        timeout_sec=0.05,
        home_dir=str(tmp_path),
    )
    assert code_t is None and timed_out_t is True

    code_e, out_e, timed_out_e = default_run_updater(
        [str(tmp_path / "does-not-exist-bin")],
        timeout_sec=5.0,
        home_dir=str(tmp_path),
    )
    assert code_e is None and timed_out_e is False and out_e


def test_update_component_agy_cli_and_outcomes(tmp_path: Path) -> None:
    store = GuardStore(str(tmp_path / "g.db"))
    try:
        groot = tmp_path / "gemini"
        agy_bin = _make_exec(groot / "bin" / "agy")
        report = _make_report(
            versions=[
                {
                    "component": "agy_cli",
                    "display_name": "Antigravity CLI (agy)",
                    "installed": True,
                    "version": "1.5.30",
                    "fixed_version": "1.5.31",
                    "path": agy_bin,
                }
            ],
            daemons=[
                {"pid": 500, "alive": True, "status": "vulnerable_live"},
                {"pid": 501, "alive": False, "status": "dead_stale"},
                {"pid": 502, "alive": True, "status": "patched"},
            ],
        )

        # Unknown component raises ValueError
        with pytest.raises(ValueError):
            update_component("bogus", store=store, report=report, gemini_roots=[str(groot)])

        # Dry run (default True)
        st, res = update_component(
            "agy_cli",
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            agy_system_candidates=(),
        )
        assert st == 200 and res["ok"] is True and res["outcome"] == "dry_run"
        assert res["method"] == "cli_update" and res["command_display"] == [os.path.realpath(agy_bin), "update"]
        assert res["requires_restart_of_pids"] == [500]
        assert res["audit_seq"] is not None

        # Execute -> updated
        refreshed = _make_report(
            versions=[{"component": "agy_cli", "installed": True, "version": "1.5.31"}],
            daemons=[{"pid": 500, "alive": True, "status": "stale_binary"}],
        )
        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            rescan_fn=lambda: refreshed,
            run_fn=lambda argv, **kw: (0, "Updated to 1.5.31", False),
            agy_system_candidates=(),
        )
        assert st == 200 and res["ok"] is True and res["outcome"] == "updated"
        assert res["new_version"] == "1.5.31" and "1.5.30 to 1.5.31" in res["message"]

        # Execute -> up_to_date (same version)
        same = _make_report(versions=[{"component": "agy_cli", "installed": True, "version": "1.5.30"}])
        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            rescan_fn=lambda: same,
            run_fn=lambda argv, **kw: (0, "Already latest", False),
            agy_system_candidates=(),
        )
        assert st == 200 and res["outcome"] == "up_to_date" and res["rescan_recommended"] is False

        # Execute -> up_to_date (no rescan / version unreadable)
        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            rescan_fn=None,
            run_fn=lambda argv, **kw: (0, "Done", False),
            agy_system_candidates=(),
        )
        assert st == 200 and res["outcome"] == "up_to_date" and res["rescan_recommended"] is True

        # Execute -> failed (non-zero & None)
        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            run_fn=lambda argv, **kw: (2, "network error --api-key=secret", False),
            agy_system_candidates=(),
        )
        assert st == 200 and res["ok"] is False and res["outcome"] == "failed" and res["exit_code"] == 2
        assert "secret" not in res["output_excerpt"]

        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            run_fn=lambda argv, **kw: (None, "ENOENT", False),
            agy_system_candidates=(),
        )
        assert st == 200 and res["outcome"] == "failed" and "launch error" in res["message"]

        # Execute -> timeout
        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            run_fn=lambda argv, **kw: (None, "partial", True),
            agy_system_candidates=(),
        )
        assert st == 200 and res["ok"] is False and res["outcome"] == "timeout"

        # Fallback: agy_cli via root/bin/agy when report is empty, and manual_only when absent
        st, res = update_component(
            "agy_cli",
            store=store,
            report=_make_report(),
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            agy_system_candidates=(),
        )
        assert res["method"] == "cli_update"

        st, res = update_component(
            "agy_cli",
            store=store,
            report=_make_report(),
            gemini_roots=[str(tmp_path / "empty")],
            home_dir=str(tmp_path),
            agy_system_candidates=(),
        )
        assert res["method"] == "manual_only" and res["supported"] is False

        # Symlink escape outside gemini_root is rejected
        outside = _make_exec(tmp_path / "outside_agy")
        esc_root = tmp_path / "esc_gemini"
        (esc_root / "bin").mkdir(parents=True)
        esc_link = esc_root / "bin" / "agy"
        esc_link.symlink_to(outside)
        _, res_esc = update_component(
            "agy_cli",
            store=store,
            report=_make_report(versions=[{"component": "agy_cli", "installed": True, "path": str(esc_link)}]),
            gemini_roots=[str(esc_root)],
            home_dir=str(tmp_path),
            agy_system_candidates=(),
        )
        assert res_esc["method"] == "manual_only"

        # Concurrent lock returns 409
        lock = threading.Lock()
        lock.acquire()
        try:
            st, res = update_component(
                "agy_cli",
                dry_run=False,
                store=store,
                report=report,
                gemini_roots=[str(groot)],
                update_lock=lock,
                agy_system_candidates=(),
            )
            assert st == 409 and res["error_code"] == "update_in_progress"
        finally:
            lock.release()

        # Lock is acquired and released cleanly on normal run
        st, res = update_component(
            "agy_cli",
            dry_run=False,
            store=store,
            report=report,
            gemini_roots=[str(groot)],
            home_dir=str(tmp_path),
            update_lock=lock,
            run_fn=lambda argv, **kw: (0, "ok", False),
            agy_system_candidates=(),
        )
        assert st == 200 and not lock.locked()

        verify = store.verify_audit_chain()
        assert verify["valid"] is True
    finally:
        store.close()


def test_update_component_desktop_ide_vscode_ls(tmp_path: Path) -> None:
    store = GuardStore(str(tmp_path / "g.db"))
    try:
        # 1. VS Code extension with code CLI and fixed_version=None warning
        code_bin = _make_exec(tmp_path / "bin" / "code")
        rep_vs = _make_report(
            versions=[
                {
                    "component": "vscode_extension",
                    "display_name": "Antigravity VS Code Extension",
                    "installed": True,
                    "version": "1.13.0",
                    "fixed_version": None,
                }
            ],
            daemons=[{"pid": 777, "alive": True, "status": "vulnerable_live"}],
        )
        _, res = update_component(
            "vscode_extension",
            store=store,
            report=rep_vs,
            gemini_roots=[],
            home_dir=str(tmp_path),
            code_candidates=(code_bin,),
        )
        assert res["method"] == "vscode_cli"
        assert res["command_display"] == [code_bin, "--install-extension", "google.google-antigravity", "--force"]
        assert res["warning"] is not None
        assert res["requires_restart_of_pids"] == []

        # VS Code without code CLI -> manual_only, execute -> manual_required
        _, res = update_component(
            "vscode_extension",
            dry_run=False,
            store=store,
            report=rep_vs,
            gemini_roots=[],
            home_dir=str(tmp_path),
            code_candidates=(),
        )
        assert res["method"] == "manual_only" and res["outcome"] == "manual_required" and res["ok"] is True

        # 2. Desktop via Homebrew cask
        brew_bin = _make_exec(tmp_path / "brew" / "brew")
        caskroom = tmp_path / "brew" / "Caskroom"
        (caskroom / "antigravity").mkdir(parents=True)
        _, res = update_component(
            "antigravity_desktop",
            store=store,
            report=_make_report(),
            gemini_roots=[],
            home_dir=str(tmp_path),
            brew_pairs=((brew_bin, str(caskroom)),),
        )
        assert res["method"] == "homebrew_cask"
        assert res["command_display"] == [brew_bin, "upgrade", "--cask", "antigravity"]

        # 3. Desktop & IDE via macOS open_app
        open_bin = _make_exec(tmp_path / "bin" / "open")
        apps = tmp_path / "Applications"
        plist = apps / "Antigravity IDE.app" / "Contents" / "Info.plist"
        plist.parent.mkdir(parents=True)
        plist.write_text("<plist/>", encoding="utf-8")
        _, res = update_component(
            "antigravity_ide",
            dry_run=True,
            store=store,
            report=_make_report(),
            gemini_roots=[],
            home_dir=str(tmp_path),
            platform_name="darwin",
            open_bin=open_bin,
            brew_pairs=(),
            app_dirs=(str(apps),),
        )
        assert res["method"] == "open_app" and res["warning"] is not None

        _, res = update_component(
            "antigravity_ide",
            dry_run=False,
            store=store,
            report=_make_report(),
            gemini_roots=[],
            home_dir=str(tmp_path),
            platform_name="darwin",
            open_bin=open_bin,
            brew_pairs=(),
            app_dirs=(str(apps),),
            run_fn=lambda argv, **kw: (0, "", False),
        )
        assert res["ok"] is True and res["outcome"] == "opened_app" and res["rescan_recommended"] is True

        # 4. Desktop on Linux without cask -> manual_only
        _, res = update_component(
            "antigravity_desktop",
            store=store,
            report=_make_report(),
            gemini_roots=[],
            home_dir=str(tmp_path),
            platform_name="linux",
            brew_pairs=(),
            app_dirs=(),
        )
        assert res["method"] == "manual_only"

        # 5. language_server -> always manual_only
        _, res = update_component(
            "language_server",
            store=store,
            report=_make_report(),
            gemini_roots=[],
            home_dir=str(tmp_path),
        )
        assert res["method"] == "manual_only" and res["manual_steps"]
        assert store.verify_audit_chain()["valid"] is True
    finally:
        store.close()


def _http_post(url: str, payload: bytes, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, data=payload, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_http_update_component_endpoint(tmp_path: Path) -> None:
    groot = tmp_path / "gemini"
    agy_bin = _make_exec(groot / "bin" / "agy")
    (groot / "bin" / "agy.version.json").write_text(json.dumps({"version": "1.5.30"}), encoding="utf-8")

    store = GuardStore(str(tmp_path / "srv.db"))
    admin_tok = secrets.token_urlsafe(18)
    viewer_tok = secrets.token_urlsafe(18)
    auth = AuthManager(admin_token=admin_tok, viewer_token=viewer_tok)
    col = TelemetryCollector(StubPlatform([make_raw_sample()]))
    scanner = AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[])
    calls: list[list[str]] = []

    def _fake_runner(argv, **kw):
        calls.append(list(argv))
        (groot / "bin" / "agy.version.json").write_text(json.dumps({"version": "1.5.31"}), encoding="utf-8")
        return 0, "ok", False

    svc = GuardService(
        store=store,
        auth=auth,
        collector=col,
        scanner=scanner,
        initial_settings=None,
        updater_run_fn=_fake_runner,
        home_dir=str(tmp_path),
    )
    svc.update_settings({"gemini_roots": [str(groot)]}, actor="test")
    svc.run_scan(include_deep_sizes=False)
    srv = create_app(host="127.0.0.1", port=0, service=svc)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/api/v1/antigravity/update-component"
        admin_h = {"Authorization": f"Bearer {admin_tok}", "Content-Type": "application/json"}
        viewer_h = {"Authorization": f"Bearer {viewer_tok}", "Content-Type": "application/json"}

        # Viewer rejected
        st, _ = _http_post(url, json.dumps({"component": "agy_cli"}).encode(), viewer_h)
        assert st == 403

        # Unknown component -> 400
        st, _ = _http_post(url, json.dumps({"component": "invalid"}).encode(), admin_h)
        assert st == 400

        # Invalid JSON body -> 400 (covers body is None early return)
        st, _ = _http_post(url, b"{not-json", admin_h)
        assert st == 400

        # Default dry_run=true -> 200 without invoking runner
        st, body = _http_post(url, json.dumps({"component": "agy_cli"}).encode(), admin_h)
        assert st == 200 and body["dry_run"] is True and body["outcome"] == "dry_run"
        assert calls == []

        # Execute -> invokes runner & rescans to 1.5.31
        st, body = _http_post(url, json.dumps({"component": "agy_cli", "dry_run": False}).encode(), admin_h)
        assert st == 200 and body["outcome"] == "updated" and body["new_version"] == "1.5.31"
        assert len(calls) == 1 and calls[0] == [os.path.realpath(agy_bin), "update"]
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)
        store.close()
