#!/usr/bin/env python3
"""Static security invariant check across Python, Rust, and Vanilla TS sources.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0

Checks high-signal web and systems security invariants:
  - Frontend: zero unsafe DOM sinks, DOMParser, createContextualFragment,
    javascript: URLs, inline scripts/handlers/style attrs, eval/Function,
    blocking native dialogs, token storage in localStorage/sessionStorage,
    or external CDN links (HTML or CSS).
  - Python: zero shell=True, eval/exec/pickle, unsafe yaml.load, SQL f-strings,
    or wildcard 0.0.0.0 default bind.
  - Rust: #![forbid(unsafe_code)] in core/store/server/cli crates, zero build.rs,
    zero wildcard 0.0.0.0 literal in non-test production code (balanced
    #[cfg(test)] block exclusion).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

WEB_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DOM_XSS_SINK", re.compile(r"\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b")),
    ("DOM_PARSER", re.compile(r"\bnew\s+DOMParser\s*\(|\bcreateContextualFragment\s*\(")),
    ("JS_PROTOCOL", re.compile(r"""['"]javascript:""", re.I)),
    ("DOC_WRITE", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("DYNAMIC_CODE", re.compile(r"(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(")),
    ("NATIVE_DIALOG", re.compile(r"(?<![.\w])(?:alert|confirm|prompt)\s*\(")),
    ("INLINE_STYLE_ATTR", re.compile(r"""setAttribute\s*\(\s*['"]style['"]""")),
    (
        "TOKEN_IN_STORAGE",
        re.compile(
            r"""(?:localStorage|sessionStorage)(?:\.setItem\s*\(|\[|\.)[^;\n]*(?:token|secret|session|auth|csrf)""",
            re.I,
        ),
    ),
)

HTML_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("INLINE_HANDLER", re.compile(r"""\son[a-z]+\s*=\s*['"]""", re.I)),
    ("INLINE_STYLE", re.compile(r"""\sstyle\s*=\s*['"]""", re.I)),
    ("INLINE_SCRIPT", re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.I)),
    ("EXTERNAL_ASSET", re.compile(r"""(?:src|href)\s*=\s*['"]https?://""", re.I)),
)

CSS_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CSS_EXTERNAL_IMPORT", re.compile(r"""@import\s+(?:url\s*\(\s*)?['"]?https?://""", re.I)),
    ("CSS_EXTERNAL_URL", re.compile(r"""url\s*\(\s*['"]?https?://""", re.I)),
)

PY_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SHELL_TRUE", re.compile(r"\bshell\s*=\s*True\b")),
    ("DYNAMIC_EXEC", re.compile(r"(?<![.\w])(?:eval|exec)\s*\(")),
    ("UNSAFE_PICKLE", re.compile(r"\bpickle\.(?:loads?|Unpickler)\b")),
    ("UNSAFE_YAML", re.compile(r"\byaml\.load\s*\(")),
    ("WILDCARD_BIND", re.compile(r"""['"]0\.0\.0\.0['"]""")),
    ("SQL_FSTRING", re.compile(r"""\.execute(?:many)?\s*\(\s*f['"]""")),
    ("CSRF_TOKEN_LEAK", re.compile(r"""['"]csrfToken['"]\s*:""")),
)

SAFE_RUST_CRATES = (
    "agy-guard-core",
    "agy-guard-store",
    "agy-guard-server",
    "agy-guard-cli",
)


def scan_lines(path: Path, rel: str, rules: tuple[tuple[str, re.Pattern[str]], ...]) -> list[str]:
    hits: list[str] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "#", "*", "/*")):
            continue
        for code, rx in rules:
            if rx.search(line):
                hits.append(f"{code}: {rel}:{lineno}: {stripped[:120]}")
    return hits


def iter_rust_prod_lines(txt: str) -> list[tuple[int, str]]:
    """Return (1-based lineno, line) excluding only balanced #[cfg(test)] items/blocks."""
    lines = txt.splitlines()
    out: list[tuple[int, str]] = []
    pending_cfg_test = False
    skip_depth = 0
    in_skip_block = False

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if in_skip_block:
            skip_depth += line.count("{") - line.count("}")
            if skip_depth <= 0:
                in_skip_block = False
                skip_depth = 0
            continue
        if stripped == "#[cfg(test)]" or stripped.startswith("#[cfg(test)] "):
            rest = stripped[len("#[cfg(test)]") :].strip()
            if not rest:
                pending_cfg_test = True
                continue
            if "{" in rest:
                depth = rest.count("{") - rest.count("}")
                if depth > 0:
                    in_skip_block = True
                    skip_depth = depth
                continue
            if rest.endswith(";"):
                continue
            pending_cfg_test = True
            continue
        if pending_cfg_test:
            if not stripped or stripped.startswith("//") or stripped.startswith("#["):
                continue
            if "{" in line:
                depth = line.count("{") - line.count("}")
                if depth > 0:
                    in_skip_block = True
                    skip_depth = depth
                pending_cfg_test = False
                continue
            if stripped.endswith(";"):
                pending_cfg_test = False
                continue
            continue
        out.append((lineno, line))
    return out


def run_audit(root: Path) -> tuple[int, list[str]]:
    findings: list[str] = []
    checked_files: set[Path] = set()

    web_src = root / "web" / "src"
    if web_src.is_dir():
        for p in sorted(web_src.rglob("*.ts")):
            checked_files.add(p)
            findings.extend(scan_lines(p, p.relative_to(root).as_posix(), WEB_FORBIDDEN))

    web_pub = root / "web" / "public"
    if web_pub.is_dir():
        for p in sorted(web_pub.rglob("*.html")):
            checked_files.add(p)
            findings.extend(scan_lines(p, p.relative_to(root).as_posix(), HTML_FORBIDDEN))
        for p in sorted(web_pub.rglob("*.css")):
            checked_files.add(p)
            findings.extend(scan_lines(p, p.relative_to(root).as_posix(), CSS_FORBIDDEN))

    py_pkg = root / "python" / "agy_guard"
    if py_pkg.is_dir():
        for p in sorted(py_pkg.rglob("*.py")):
            checked_files.add(p)
            findings.extend(scan_lines(p, p.relative_to(root).as_posix(), PY_FORBIDDEN))

    rust_crates = root / "rust" / "crates"
    if rust_crates.is_dir():
        for build_rs in sorted(rust_crates.rglob("build.rs")):
            if "target" not in build_rs.parts:
                findings.append(f"RUST_BUILD_RS: {build_rs.relative_to(root).as_posix()}")
        for crate in SAFE_RUST_CRATES:
            cdir = rust_crates / crate / "src"
            if not cdir.is_dir():
                continue
            for entry_name in ("lib.rs", "main.rs"):
                ep = cdir / entry_name
                if ep.is_file():
                    checked_files.add(ep)
                    txt = ep.read_text(encoding="utf-8")
                    if "#![forbid(unsafe_code)]" not in txt:
                        findings.append(f"MISSING_FORBID_UNSAFE: {ep.relative_to(root).as_posix()}")
        for p in sorted(rust_crates.rglob("*.rs")):
            if "target" in p.parts or "tests" in p.parts:
                continue
            checked_files.add(p)
            txt = p.read_text(encoding="utf-8")
            for lineno, line in iter_rust_prod_lines(txt):
                if '"0.0.0.0"' in line and not line.strip().startswith("//"):
                    findings.append(f"WILDCARD_BIND: {p.relative_to(root).as_posix()}:{lineno}")

    return len(checked_files), findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    checked, findings = run_audit(args.root.resolve())
    if checked == 0:
        print("SECURITY_AUDIT_FAIL: 0 files scanned", file=sys.stderr)
        return 2
    if findings:
        for item in findings:
            print(f"FAIL: {item}")
        print(f"SECURITY_AUDIT_FAIL checked={checked} findings={len(findings)}")
        return 1
    print(f"SECURITY_AUDIT_PASS checked={checked} findings=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
