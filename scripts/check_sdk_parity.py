#!/usr/bin/env python3
"""Source-parity check for the Python SDK (ADR-001, Phase 1 / P-A review).

``sibna-protc/sdks/python/`` is the single source of truth for the ``sibna``
package; ``SibnaOfficial/libsa`` is distribution-only. This script computes a
deterministic SHA-256 manifest of the package sources and can:

  --write            (re)generate sdks/python/PARITY_MANIFEST.json
  --check [ROOT]     verify ROOT (default: sdks/python) matches the manifest

The manifest travels with releases: distribution CI (including libsa's, see
PHASE_A_REVIEW.md) runs ``--check`` against its packaged tree so any drift
between the release source and the published package fails loudly instead of
forking the SDK functionally.

Determinism rules: paths are POSIX-style relative paths, sorted; hashing
normalizes CRLF -> LF first, so Windows (CRLF) and Linux (LF) checkouts of
the same content produce identical manifests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = REPO_ROOT / "sdks" / "python"
MANIFEST_PATH = DEFAULT_ROOT / "PARITY_MANIFEST.json"

TRACKED_DIRS = ("sibna",)
TRACKED_FILES = ("pyproject.toml",)


def _normalized(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def compute_manifest(root: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for rel_dir in TRACKED_DIRS:
        base = root / rel_dir
        if not base.is_dir():
            raise SystemExit(f"parity root missing package dir: {base}")
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                rel = path.relative_to(root).as_posix()
                entries[rel] = hashlib.sha256(_normalized(path)).hexdigest()
    for rel in TRACKED_FILES:
        path = root / rel
        if path.is_file():
            entries[rel] = hashlib.sha256(_normalized(path)).hexdigest()
    return dict(sorted(entries.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="regenerate PARITY_MANIFEST.json")
    group.add_argument(
        "--check",
        nargs="?",
        const=str(DEFAULT_ROOT),
        metavar="ROOT",
        help="verify ROOT tree against the manifest (default: sdks/python)",
    )
    parser.add_argument(
        "--manifest",
        default=str(MANIFEST_PATH),
        help="manifest path (default: sdks/python/PARITY_MANIFEST.json)",
    )
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    if args.write:
        root = manifest_path.parent
        manifest = compute_manifest(root)
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"wrote {manifest_path} ({len(manifest)} files)")
        return 0

    root = Path(args.check)
    expected: dict[str, str] = json.loads(manifest_path.read_text(encoding="utf-8"))
    actual = compute_manifest(root)
    drift = []
    for rel in sorted(set(expected) | set(actual)):
        if expected.get(rel) != actual.get(rel):
            drift.append(rel)
    if drift:
        print("SOURCE-PARITY DRIFT detected (ADR-001):", file=sys.stderr)
        for rel in drift:
            print(f"  {rel}: manifest={expected.get(rel)} actual={actual.get(rel)}", file=sys.stderr)
        return 1
    print(f"source-parity OK: {len(actual)} files match {manifest_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
