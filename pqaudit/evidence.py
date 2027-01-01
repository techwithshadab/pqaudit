"""Bind a finding to the bytes it was found in, so a second party can check it again.

A finding names a file and a line. That says where to look, not what was there: the file can change
after the scan. Each file-based finding can carry a SHA-256 of the whole file and of the line, and
every report can carry a digest of the rules and classification that produced it. Anyone with the
same checkout and the same pqaudit can then re-run the scan and compare. Nothing here signs
anything: it is reproducibility against a trusted checkout, not attestation.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re

from .inventory import _FILE_SOURCES, split_location

_MAX_BYTES = 64 * 1024 * 1024
_PACKAGE = Path(__file__).parent
# What decides whether something is a finding and how it is classified.
_RULE_SOURCES = ("classify.py", "standards.py", "rulefiles.py", "rules")


def _digest_files(paths: list[tuple[str, Path]]) -> str:
    h = hashlib.sha256()
    for name, path in sorted(paths):
        h.update(name.encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def ruleset_digest(extra_rule_files: tuple[str, ...] | list[str] = ()) -> str:
    """SHA-256 over pqaudit's built-in rules and classification, and any rule files given with --rules."""
    files: list[tuple[str, Path]] = []
    for item in _RULE_SOURCES:
        path = _PACKAGE / item
        if path.is_dir():
            files += [
                (str(p.relative_to(_PACKAGE)), p)
                for p in path.rglob("*")
                if p.is_file() and p.suffix in (".py", ".json") and "__pycache__" not in p.parts
            ]
        elif path.is_file():
            files.append((item, path))
    for extra in extra_rule_files:
        path = Path(extra)
        if path.is_file():
            files.append((f"extra:{path.name}", path))
    return _digest_files(files)


def _file_part(location: str, source: str) -> tuple[str, int | None]:
    # `requirements.txt (rsa)` names a package; `server.pem#1` a certificate in a chain.
    cleaned = re.sub(r"\s+\([^)]+\)$", "", location).split("#", 1)[0]
    return split_location(cleaned, source)


class EvidenceHasher:
    """Hashes the files findings point at, reading each file once."""

    def __init__(self, roots: tuple[str, ...] = ()):
        self._roots = tuple(Path(r) for r in roots)
        self._files: dict[Path, bytes | None] = {}

    def _resolve(self, name: str) -> Path | None:
        candidates = [Path(name)]
        for root in self._roots:
            candidates.append((root if root.is_dir() else root.parent) / name)
        for path in candidates:
            try:
                if path.is_file():
                    return path.resolve()
            except OSError:
                continue
        return None

    def _read(self, path: Path) -> bytes | None:
        if path not in self._files:
            try:
                self._files[path] = path.read_bytes() if path.stat().st_size <= _MAX_BYTES else None
            except OSError:
                self._files[path] = None
        return self._files[path]

    def evidence(self, location: str, source: str) -> dict[str, str]:
        """`{"file_sha256": ..., "line_sha256": ...}` for a finding in a file, or {} when there is no file."""
        if source not in _FILE_SOURCES:
            return {}
        name, line = _file_part(location, source)
        path = self._resolve(name)
        data = self._read(path) if path is not None else None
        if data is None:
            return {}
        out = {"file_sha256": hashlib.sha256(data).hexdigest()}
        lines = data.split(b"\n")
        if line is not None and 1 <= line <= len(lines):
            out["line_sha256"] = hashlib.sha256(lines[line - 1].rstrip(b"\r")).hexdigest()
        return out
