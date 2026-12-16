#!/usr/bin/env python3
"""Public-repository hygiene, SemVer lockstep, and leak-prevention scanner.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0

Uses split-token patterns so scanner source never embeds sensitive literals.
Scans line-by-line with linear matching (no backtracking regexes).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".jj",
    "node_modules",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "var",
    "archive",
    "htmlcov",
}

BINARY_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".gz",
    ".zip",
    ".woff2",
    ".dylib",
    ".so",
    ".a",
    ".db",
}


def _build_forbidden_patterns() -> list[tuple[str, re.Pattern[str]]]:
    # Generic public-repo hygiene rules. Pass organization-specific or personal
    # tokens via `--extra-denylist <path>` so they never live in the repo.
    rules: list[tuple[str, str]] = [
        ("INTERNAL_HOST", r"\.corp\.[a-z0-9-]+\.[a-z]{2,}"),
        ("INTERNAL_HOST", r"\.internal\b"),
        ("INTERNAL_PATH", r"//depot/"),
        ("INTERNAL_LINK", r"\bb/\d{7,}\b"),
        ("INTERNAL_LINK", r"\bcl/\d{7,}\b"),
        ("INTERNAL_LINK", r"\bgo/[a-z0-9][a-z0-9_-]{2,}"),
        ("LOCAL_PATH", r"/Users/(?!example/)[a-z][a-z0-9_-]{1,24}/(?:Dev|Documents|Desktop|Downloads|\.gemini)"),
        ("LOCAL_HOME", r"/home/(?!example/)[a-z][a-z0-9_-]{1,24}/\.gemini"),
        ("TOOL_FOOTER", "Comment created using " + "go/"),
    ]
    return [(label, re.compile(expr, re.IGNORECASE)) for label, expr in rules]


def _load_extra_patterns(extra_file: Path | None) -> list[tuple[str, re.Pattern[str]]]:
    if extra_file is None:
        return []
    if not extra_file.is_file():
        raise FileNotFoundError(f"--extra-denylist file not found: {extra_file}")
    out: list[tuple[str, re.Pattern[str]]] = []
    for raw in extra_file.read_text(encoding="utf-8").splitlines():
        token = raw.strip()
        if not token or token.startswith("#"):
            continue
        out.append(("EXTRA_DENY", re.compile(re.escape(token), re.IGNORECASE)))
    return out


def _is_false_positive_go_link(line: str, match: re.Match[str]) -> bool:
    prefix = line[: match.start()]
    return prefix.endswith(("/", ".", "-"))


def check_version_lockstep(root: Path) -> list[str]:
    """Verify three independent locksteps:
    1. App VERSION across all packages, Rust internal path-dep pins, UI, and OpenAPI.
    2. Wire SCHEMA_VERSION across contracts/advisories.json, Python, and Rust.
    3. SQLite DB_SCHEMA_VERSION across contracts/schema.sql (PRAGMA user_version)
       and python/agy_guard/__init__.py (Rust embeds the mirrored schema.sql
       checked by scripts/sync_assets.py --check).
    """
    issues: list[str] = []
    ver_file = root / "VERSION"
    if not ver_file.is_file():
        return ["Missing VERSION file"]
    expected_app = ver_file.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", expected_app):
        issues.append(f"VERSION is not valid SemVer 2.0.0: {expected_app!r}")
        return issues

    app_checks: list[tuple[str, str | None]] = []
    py_toml = root / "python" / "pyproject.toml"
    if py_toml.is_file():
        m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', py_toml.read_text(encoding="utf-8"))
        app_checks.append(("python/pyproject.toml", m.group(1) if m else None))

    py_init = root / "python" / "agy_guard" / "__init__.py"
    py_init_txt = py_init.read_text(encoding="utf-8") if py_init.is_file() else ""
    if py_init_txt:
        m = re.search(r'(?m)^__version__\s*=\s*"([^"]+)"', py_init_txt)
        app_checks.append(("python/agy_guard/__init__.py:__version__", m.group(1) if m else None))

    rs_toml = root / "rust" / "Cargo.toml"
    if rs_toml.is_file():
        rs_txt = rs_toml.read_text(encoding="utf-8")
        m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', rs_txt)
        app_checks.append(("rust/Cargo.toml:workspace.package.version", m.group(1) if m else None))
        for dep_m in re.finditer(
            r'(?m)^(agy-guard-[a-z0-9-]+)\s*=\s*\{[^}]*\bpath\s*=\s*"crates/[^"]+"[^}]*\bversion\s*=\s*"([^"]+)"',
            rs_txt,
        ):
            app_checks.append((f"rust/Cargo.toml:{dep_m.group(1)}", dep_m.group(2)))

    web_pkg = root / "web" / "package.json"
    if web_pkg.is_file():
        data = json.loads(web_pkg.read_text(encoding="utf-8"))
        app_checks.append(("web/package.json", data.get("version")))

    openapi = root / "contracts" / "openapi.yaml"
    if openapi.is_file():
        m = re.search(r"(?m)^  version:\s*([^\s]+)", openapi.read_text(encoding="utf-8"))
        app_checks.append(("contracts/openapi.yaml", m.group(1).strip('"\'') if m else None))

    web_types = root / "web" / "src" / "types.ts"
    if web_types.is_file():
        m = re.search(r'(?m)^export const APP_VERSION\s*=\s*"([^"]+)"', web_types.read_text(encoding="utf-8"))
        app_checks.append(("web/src/types.ts:APP_VERSION", m.group(1) if m else None))

    for label, found in app_checks:
        if found != expected_app:
            issues.append(f"VERSION_DRIFT: {label} has {found!r}, expected {expected_app!r}")

    # Wire SCHEMA_VERSION lockstep (independent of app MINOR/PATCH bumps)
    schema_checks: list[tuple[str, str | None]] = []
    advisories = root / "contracts" / "advisories.json"
    if advisories.is_file():
        data = json.loads(advisories.read_text(encoding="utf-8"))
        schema_checks.append(("contracts/advisories.json:schema_version", data.get("schema_version")))
    if py_init_txt:
        m = re.search(r'(?m)^SCHEMA_VERSION\s*=\s*"([^"]+)"', py_init_txt)
        schema_checks.append(("python/agy_guard/__init__.py:SCHEMA_VERSION", m.group(1) if m else None))
    rs_core = root / "rust" / "crates" / "agy-guard-core" / "src" / "lib.rs"
    if rs_core.is_file():
        m = re.search(r'(?m)^pub const SCHEMA_VERSION:\s*&str\s*=\s*"([^"]+)"', rs_core.read_text(encoding="utf-8"))
        schema_checks.append(("rust/crates/agy-guard-core/src/lib.rs:SCHEMA_VERSION", m.group(1) if m else None))
    if schema_checks:
        expected_schema = schema_checks[0][1]
        if not expected_schema or not re.fullmatch(r"\d+\.\d+\.\d+", expected_schema):
            issues.append(f"SCHEMA_VERSION_INVALID: {schema_checks[0][0]} has {expected_schema!r}")
        else:
            for label, found in schema_checks[1:]:
                if found != expected_schema:
                    issues.append(f"SCHEMA_VERSION_DRIFT: {label} has {found!r}, expected {expected_schema!r}")

    # SQLite DB_SCHEMA_VERSION (PRAGMA user_version) lockstep
    schema_sql = root / "contracts" / "schema.sql"
    if schema_sql.is_file():
        m_sql = re.search(r"(?i)PRAGMA\s+user_version\s*=\s*(\d+)", schema_sql.read_text(encoding="utf-8"))
        sql_ver = m_sql.group(1) if m_sql else None
        if sql_ver is None:
            issues.append("DB_SCHEMA_VERSION_MISSING: contracts/schema.sql lacks PRAGMA user_version")
        elif py_init_txt:
            m_py = re.search(r"(?m)^DB_SCHEMA_VERSION\s*=\s*(\d+)", py_init_txt)
            py_db_ver = m_py.group(1) if m_py else None
            if py_db_ver != sql_ver:
                issues.append(
                    f"DB_SCHEMA_VERSION_DRIFT: python/agy_guard/__init__.py has {py_db_ver!r}, "
                    f"contracts/schema.sql has {sql_ver!r}"
                )

    return issues


def scan_repo(root: Path, extra_file: Path | None = None) -> tuple[int, list[str]]:
    patterns = _build_forbidden_patterns() + _load_extra_patterns(extra_file)
    findings: list[str] = []
    scanned = 0
    self_rel = Path("scripts/oss_hygiene_check.py")

    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.is_symlink():
            findings.append(f"SYMLINK: {rel.as_posix()}")
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in BINARY_EXTS or path.name == ".DS_Store":
            continue
        if rel == self_rel:
            continue
        if path.stat().st_size > 2_000_000:
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, rx in patterns:
                for match in rx.finditer(line):
                    if label == "INTERNAL_LINK" and match.group(0).lower().startswith("go/"):
                        if _is_false_positive_go_link(line, match):
                            continue
                    findings.append(f"{label}: {rel.as_posix()}:{lineno}: matched {match.group(0)!r}")

    findings.extend(check_version_lockstep(root))
    return scanned, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--extra-denylist", type=Path, default=None, help="Optional file of extra forbidden literals")
    args = parser.parse_args(argv)
    scanned, findings = scan_repo(args.root.resolve(), args.extra_denylist)
    if findings:
        for item in findings:
            print(f"FAIL: {item}")
        print(f"OSS_HYGIENE_FAIL scanned={scanned} findings={len(findings)}")
        return 1
    print(f"OSS_HYGIENE_PASS scanned={scanned} findings=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
