#!/usr/bin/env python3
"""Sync shared contracts and compiled Vanilla TS assets into both editions.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0

Copies physical files (zero symlinks) so both python/ and rust/ remain
standalone distributions, and supports --check to fail closed on SHA-256 drift.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CONTRACT_MIRRORS: tuple[tuple[Path, tuple[Path, ...]], ...] = (
    (
        ROOT / "contracts" / "schema.sql",
        (
            ROOT / "python" / "agy_guard" / "data" / "schema.sql",
            ROOT / "rust" / "crates" / "agy-guard-core" / "data" / "schema.sql",
        ),
    ),
    (
        ROOT / "contracts" / "advisories.json",
        (
            ROOT / "python" / "agy_guard" / "data" / "advisories.json",
            ROOT / "rust" / "crates" / "agy-guard-core" / "data" / "advisories.json",
        ),
    ),
)

WEB_SRC = ROOT / "web" / "dist"
WEB_TARGETS: tuple[Path, ...] = (
    ROOT / "python" / "agy_guard" / "static",
    ROOT / "rust" / "dist",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_manifest(base: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    if not base.is_dir():
        return manifest
    for entry in sorted(base.rglob("*")):
        if entry.name in {".gitkeep", ".DS_Store"}:
            continue
        if entry.is_symlink():
            raise RuntimeError(f"Symlink refused in mirrored tree: {entry}")
        if entry.is_file():
            manifest[entry.relative_to(base).as_posix()] = sha256_file(entry)
    return manifest


def sync_contracts(check_only: bool) -> list[str]:
    mismatches: list[str] = []
    for src, targets in CONTRACT_MIRRORS:
        if not src.is_file():
            mismatches.append(f"Missing contract source: {src}")
            continue
        src_hash = sha256_file(src)
        for dst in targets:
            if check_only:
                if dst.is_symlink():
                    mismatches.append(f"Symlink instead of physical copy: {dst}")
                elif not dst.is_file() or sha256_file(dst) != src_hash:
                    mismatches.append(f"Contract drift: {dst.relative_to(ROOT)} != {src.relative_to(ROOT)}")
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                if dst.is_symlink():
                    dst.unlink()
                shutil.copyfile(src, dst)
    return mismatches


def sync_web(check_only: bool) -> list[str]:
    mismatches: list[str] = []
    if not WEB_SRC.is_dir():
        return [f"Missing built frontend directory: {WEB_SRC.relative_to(ROOT)}"]
    try:
        src_manifest = tree_manifest(WEB_SRC)
    except RuntimeError as exc:
        return [str(exc)]
    if not src_manifest:
        return [f"Empty built frontend directory: {WEB_SRC.relative_to(ROOT)}"]
    for dst in WEB_TARGETS:
        if check_only:
            try:
                dst_manifest = tree_manifest(dst)
            except RuntimeError as exc:
                mismatches.append(str(exc))
                continue
            if dst_manifest != src_manifest:
                missing = sorted(set(src_manifest) - set(dst_manifest))
                extra = sorted(set(dst_manifest) - set(src_manifest))
                changed = sorted(
                    k for k in set(src_manifest) & set(dst_manifest) if src_manifest[k] != dst_manifest[k]
                )
                mismatches.append(
                    f"Web dist drift in {dst.relative_to(ROOT)}: "
                    f"missing={missing} extra={extra} changed={changed}"
                )
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            had_gitkeep = (dst / ".gitkeep").is_file()
            stage = dst.parent / f".{dst.name}.stage-{os.getpid()}"
            backup = dst.parent / f".{dst.name}.prev-{os.getpid()}"
            if stage.exists() or stage.is_symlink():
                shutil.rmtree(stage) if stage.is_dir() and not stage.is_symlink() else stage.unlink()
            if backup.exists() or backup.is_symlink():
                shutil.rmtree(backup) if backup.is_dir() and not backup.is_symlink() else backup.unlink()
            swapped = False
            try:
                stage.mkdir(parents=True, exist_ok=True)
                for rel_posix in sorted(src_manifest):
                    src_file = WEB_SRC / rel_posix
                    dst_file = stage / rel_posix
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src_file, dst_file)
                if had_gitkeep:
                    (stage / ".gitkeep").write_bytes(b"")
                if dst.is_symlink():
                    dst.unlink()
                elif dst.exists():
                    dst.rename(backup)
                try:
                    stage.rename(dst)
                    swapped = True
                except OSError:
                    if backup.exists() and not dst.exists():
                        backup.rename(dst)
                    raise
            finally:
                if not swapped and stage.exists():
                    shutil.rmtree(stage, ignore_errors=True)
                if backup.exists() and dst.exists():
                    shutil.rmtree(backup, ignore_errors=True)
    return mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify SHA-256 parity without writing")
    parser.add_argument("--contracts-only", action="store_true", help="Only process contracts/")
    args = parser.parse_args(argv)

    mismatches = sync_contracts(args.check)
    if not args.contracts_only:
        mismatches.extend(sync_web(args.check))

    if mismatches:
        for msg in mismatches:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    mode = "CHECK" if args.check else "SYNC"
    web_files = 0 if args.contracts_only else len(tree_manifest(WEB_SRC))
    print(f"SYNC_ASSETS_{mode}_OK contracts={len(CONTRACT_MIRRORS)} web_files={web_files}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
