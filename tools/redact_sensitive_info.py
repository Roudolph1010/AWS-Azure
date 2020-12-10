#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
MAILTO_RE = re.compile(r"(?i)mailto:\s*([^\s\"'>)]+)")
URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'>)]+")

# Common attribution lines in C/C++/header comments and docs.
# Matches "\author" and also escaped variants like "\\author".
AUTHOR_LINE_RE = re.compile(r"(?im)^[ \t]*\*[ \t]*(?:\\+author|@author|author)\b.*(?:\r?\n)")
AUTHOR_COLON_LINE_RE = re.compile(r"(?im)^[ \t]*\*[ \t]*Author:[^\r\n]*(?:\r?\n)")
MAIL_LINE_RE = re.compile(r"(?im)^[ \t]*\*{1,2}[ \t]*mail:[^\r\n]*(?:\r?\n)")
COPYRIGHT_LINE_RE = re.compile(
    r"(?im)^(?P<lead>[ \t]*(?:\*+[ \t]*)?)Copyright[ \t]*\([cC]\)[ \t]*(?P<year>\d{4})(?P<rest>[^\r\n]*)(?P<eol>\r?\n)"
)


DEFAULT_TEXT_EXTS = {
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hpp",
    ".hh",
    ".md",
    ".txt",
    ".rst",
    ".pro",
    ".cmake",
    ".mk",
    ".make",
    ".yml",
    ".yaml",
    ".json",
    ".xml",
    ".mex",
    ".html",
    ".htm",
    ".js",
    ".ts",
    ".py",
    ".ps1",
    ".bat",
    ".sh",
    ".ini",
    ".cfg",
    ".conf",
    ".properties",
    ".toml",
    ".gradle",
    ".url",
    ".cs",
    ".java",
    ".go",
    ".rs",
}


@dataclass(frozen=True)
class Change:
    path: Path
    before_size: int
    after_size: int


def is_probably_binary(data: bytes) -> bool:
    if b"\x00" in data:
        return True
    # Heuristic: lots of non-text bytes in first chunk
    chunk = data[:8192]
    if not chunk:
        return False
    textish = sum(1 for b in chunk if b in b"\t\r\n" or 32 <= b <= 126)
    return (textish / len(chunk)) < 0.75


def should_skip_path(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    if ".git" in parts:
        return True
    # Don't let the scrubber self-modify.
    if path.name.lower() == "redact_sensitive_info.py":
        return True
    # Skip common vendored/binary build dirs
    for bad in ("node_modules", "dist", "build", "out", ".vs", ".idea"):
        if bad in parts:
            return True
    return False


def iter_candidate_files(root: Path, include_all: bool) -> Iterable[Path]:
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if should_skip_path(p):
            continue
        if include_all:
            yield p
            continue
        if p.suffix.lower() in DEFAULT_TEXT_EXTS:
            yield p


def redact_text(text: str) -> str:
    # Drop whole attribution lines first (keeps formatting cleaner than partial redaction).
    text = AUTHOR_LINE_RE.sub("", text)
    text = AUTHOR_COLON_LINE_RE.sub("", text)
    text = MAIL_LINE_RE.sub("", text)

    # Redact person/org names in copyright lines while preserving the year.
    # Example: "* Copyright (c) 2019 John Doe" -> "* Copyright (c) 2019 [redacted]"
    text = COPYRIGHT_LINE_RE.sub(r"\g<lead>Copyright (c) \g<year> [redacted]\g<eol>", text)

    # Replace emails and mailto targets.
    text = MAILTO_RE.sub("[redacted-email]", text)
    text = EMAIL_RE.sub("[redacted-email]", text)

    # Replace URLs.
    text = URL_RE.sub("[redacted-url]", text)
    return text


def process_file(path: Path, write: bool) -> Change | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None

    if is_probably_binary(data):
        return None

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        # Fall back to latin-1 to preserve bytes 1:1 when re-encoding is needed.
        text = data.decode("latin-1")

    redacted = redact_text(text)
    if redacted == text:
        return None

    if write:
        # Preserve original encoding choice: if utf-8 decode worked, write utf-8.
        # Otherwise, write latin-1.
        encoding = "utf-8"
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            encoding = "latin-1"
        path.write_text(redacted, encoding=encoding, newline="")

    return Change(path=path, before_size=len(text), after_size=len(redacted))


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Redact emails, author attribution lines, and URLs from text files."
    )
    ap.add_argument(
        "--root",
        default=".",
        help="Repo root to scan (default: current directory).",
    )
    ap.add_argument(
        "--write",
        action="store_true",
        help="Actually modify files in-place. Without this flag, does a dry run.",
    )
    ap.add_argument(
        "--include-all-files",
        action="store_true",
        help="Scan all files (still skips probable binaries). Default scans common text extensions.",
    )
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.exists():
        print(f"Root does not exist: {root}", file=sys.stderr)
        return 2

    changes: list[Change] = []
    for p in iter_candidate_files(root, include_all=args.include_all_files):
        ch = process_file(p, write=args.write)
        if ch is not None:
            changes.append(ch)

    if not changes:
        print("No changes needed.")
        return 0

    # Print a compact summary for traceability.
    print(("WROTE" if args.write else "DRY-RUN") + f": {len(changes)} file(s) would change.")
    for c in changes[:200]:
        rel = os.path.relpath(str(c.path), str(root))
        print(f"- {rel} ({c.before_size} -> {c.after_size} chars)")
    if len(changes) > 200:
        print(f"... and {len(changes) - 200} more")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

