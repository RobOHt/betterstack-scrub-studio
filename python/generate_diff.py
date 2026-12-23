#!/usr/bin/env python3
"""Generate unified diff comparing official-scrub-errors.py vs scrub_errors_fixed.py."""
from __future__ import annotations

import difflib
from pathlib import Path


def generate_unified_diff(
    official_path: Path | None = None,
    fixed_path: Path | None = None,
    output_path: Path | None = None,
) -> str:
    repo_root = Path(__file__).resolve().parent.parent
    official = official_path or (repo_root / "fixtures" / "official-scrub-errors.py")
    fixed = fixed_path or (repo_root / "python" / "scrub_errors_fixed.py")
    out = output_path or (repo_root / "python" / "scrub-errors.diff")

    official_lines = official.read_text(encoding="utf-8").splitlines(keepends=False)
    fixed_lines = fixed.read_text(encoding="utf-8").splitlines(keepends=False)

    diff_lines = list(
        difflib.unified_diff(
            official_lines,
            fixed_lines,
            fromfile="a/fixtures/official-scrub-errors.py",
            tofile="b/python/scrub_errors_fixed.py",
            lineterm="",
        )
    )
    diff_text = "\n".join(diff_lines) + "\n"
    out.write_text(diff_text, encoding="utf-8")
    return diff_text


def main() -> None:
    diff_text = generate_unified_diff()
    print(f"Wrote python/scrub-errors.diff ({len(diff_text.splitlines())} lines)")


if __name__ == "__main__":
    main()
