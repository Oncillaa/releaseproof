"""Deterministic SHA-256 manifests for explicitly named files."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from .core import (
    SCHEMA, CheckError, artifact_file, finding, json_text, path_issues,
    portable_key, regular_file, report,
)

MAX_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 10_000
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _root(path: Path) -> Path:
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise CheckError("artifact root is not a directory")
    return root


def _validate_names(names: list[str]):
    if not 1 <= len(names) <= MAX_ENTRIES:
        raise CheckError(f"expected between 1 and {MAX_ENTRIES} artifact paths")
    seen: set[str] = set()
    for name in names:
        if type(name) is not str or not name or name.endswith("/") or path_issues(name):
            raise CheckError("expected canonical, portable, relative artifact paths")
        key = portable_key(name)
        if key in seen:
            raise CheckError("duplicate or nonportable collision in artifact paths")
        seen.add(key)


def _identity(st: os.stat_result) -> tuple:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _digest(root: Path, name: str, expected_size: int | None = None) -> tuple[str | None, int]:
    checksum = hashlib.sha256()
    size = 0
    with artifact_file(root, name) as stream:
        before = os.fstat(stream.fileno())
        if expected_size is not None and before.st_size != expected_size:
            return None, before.st_size
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > before.st_size:
                raise CheckError("artifact grew while reading")
            checksum.update(chunk)
        after = os.fstat(stream.fileno())
    if _identity(before) != _identity(after) or size != before.st_size:
        raise CheckError("artifact changed while hashing")
    return checksum.hexdigest(), size


def create_manifest(root_path: Path, names: list[str]) -> dict:
    _validate_names(names)
    root = _root(root_path)
    artifacts = []
    for name in sorted(names):
        try:
            digest, size = _digest(root, name)
        except (OSError, CheckError) as error:
            raise CheckError(f"cannot hash artifact {name!a}") from error
        artifacts.append({"path": name, "size": size, "sha256": digest})
    manifest = {"schema": SCHEMA, "algorithm": "sha256", "artifacts": artifacts}
    if len(json_text(manifest)) > MAX_BYTES:
        raise CheckError("manifest exceeds input size limit")
    return manifest


def _unique_pairs(pairs: list[tuple]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise CheckError("manifest has duplicate JSON object keys")
        result[key] = value
    return result


def _reject_constant(_value: str):
    raise CheckError("manifest has a non-JSON number")


def _read_manifest(path: Path) -> list[dict]:
    with regular_file(path) as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise CheckError("manifest exceeds input size limit")
    try:
        manifest = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise CheckError("manifest is not valid UTF-8 JSON") from error
    if (
        type(manifest) is not dict
        or set(manifest) != {"schema", "algorithm", "artifacts"}
        or type(manifest["schema"]) is not int
        or manifest["schema"] != SCHEMA
        or manifest["algorithm"] != "sha256"
        or type(manifest["artifacts"]) is not list
    ):
        raise CheckError("unsupported manifest schema; expected schema 1 with sha256")
    rows = manifest["artifacts"]
    names = []
    for row in rows:
        if (
            type(row) is not dict
            or set(row) != {"path", "size", "sha256"}
            or type(row["size"]) is not int
            or row["size"] < 0
            or type(row["sha256"]) is not str
            or not DIGEST.fullmatch(row["sha256"])
        ):
            raise CheckError("invalid manifest artifact record")
        names.append(row["path"])
    _validate_names(names)
    return sorted(rows, key=lambda row: row["path"])


def verify_manifest(root_path: Path, manifest_path: Path) -> dict:
    rows = _read_manifest(manifest_path)
    root = _root(root_path)
    findings = []
    matched = 0
    for row in rows:
        name = row["path"]
        try:
            digest, size = _digest(root, name, row["size"])
        except FileNotFoundError:
            findings.append(finding("fail", "artifact_missing", name))
        except (OSError, CheckError):
            findings.append(finding("fail", "artifact_unreadable_or_unsafe", name))
        else:
            if size != row["size"]:
                findings.append(finding("fail", "size_mismatch", name))
            elif digest != row["sha256"]:
                findings.append(finding("fail", "sha256_mismatch", name))
            else:
                matched += 1
    return report("manifest", findings, expected=len(rows), matched=matched)
