"""Input validation, portable names, and deterministic reports."""

from __future__ import annotations

import json
import os
import re
import stat
import unicodedata
from contextlib import contextmanager
from pathlib import Path

SCHEMA = 1
NOTICE = "Local checks only; not a malware scanner, signature verifier, or provenance verifier."
LEVEL = {"pass": 0, "warn": 1, "fail": 2}
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])\Z", re.I)


class CheckError(Exception):
    """The input could not be checked."""


def path_issues(name: str) -> set[str]:
    path = name.replace("\\", "/")
    parts = path.removesuffix("/").split("/")
    issues = set()
    if path.startswith("/") or re.match(r"[a-zA-Z]:", path):
        issues.add("absolute_path")
    if ".." in parts:
        issues.add("parent_path")
    if any(part == "." or (not part and not path.startswith("/")) for part in parts):
        issues.add("noncanonical_path")
    if "\\" in name:
        issues.add("backslash_path")
    if any(
        unicodedata.category(char) in {"Cc", "Cf", "Cs"}
        for char in name
    ):
        issues.add("unsafe_path_character")
    if any(
        part.endswith((" ", "."))
        or any(char in '<>:"|?*' for char in part)
        or DEVICE.fullmatch(part.split(".", 1)[0].rstrip(" "))
        for part in parts if part not in {".", ".."}
    ):
        issues.add("nonportable_path")
    return issues


def portable_key(name: str) -> str:
    """Conservative comparison for NFC/case-insensitive Windows-like paths."""
    parts = name.replace("\\", "/").removesuffix("/").split("/")
    return "/".join(
        unicodedata.normalize("NFC", part.casefold()).rstrip(" .")
        for part in parts
    )


def is_link(info: os.stat_result) -> bool:
    flags = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(flags & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)


@contextmanager
def regular_file(path: Path):
    """Open one explicitly selected regular local file, not a final symlink."""
    before = path.lstat()
    if is_link(before) or not stat.S_ISREG(before.st_mode):
        raise CheckError("not a regular file or is a link")
    fd = os.open(path, _open_flags() | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise CheckError("file changed while opening")
        yield stream


@contextmanager
def artifact_file(root: Path, name: str):
    """Walk below the chosen root; refuse symlinks and junctions in the path."""
    parts = name.split("/")
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(root, flags)
        try:
            for part in parts[:-1]:
                next_directory = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = next_directory
            before = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
            if is_link(before) or not stat.S_ISREG(before.st_mode):
                raise CheckError("not a regular file or is a link")
            fd = os.open(parts[-1], _open_flags() | os.O_NOFOLLOW, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                after = os.fstat(stream.fileno())
                if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
                    raise CheckError("file changed while opening")
                yield stream
        finally:
            os.close(directory)
        return
    directory_path = root
    for part in parts[:-1]:
        directory_path = directory_path / part
        info = directory_path.lstat()
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise CheckError("parent is not a regular directory or is a link")
    with regular_file(directory_path / parts[-1]) as stream:
        yield stream


def json_text(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n"


def finding(level: str, code: str, path: str | None = None) -> dict:
    item = {"level": level, "code": code}
    if path is not None:
        item["path"] = path
    return item


def report(check: str, findings: list[dict], **summary) -> dict:
    findings = sorted(
        findings, key=lambda row: (-LEVEL[row["level"]], row["code"], row.get("path", ""))
    )
    return {
        "schema": SCHEMA,
        "check": check,
        "risk": findings[0]["level"] if findings else "pass",
        "summary": summary,
        "findings": findings,
        "scope": NOTICE,
    }


def markdown_text(result: dict) -> str:
    lines = [
        f"# ReleaseProof: {result['check']}",
        "",
        f"**Result:** {result['risk'].upper()}",
        "",
        result["scope"],
        "",
        "## Summary",
        "",
    ]
    for key, value in sorted(result["summary"].items()):
        # Summary keys are fixed by the check, not by archive input.
        lines.append(f"- `{key}`: `{json.dumps(value, sort_keys=True)}`")
    lines += ["", "## Findings", ""]
    if not result["findings"]:
        lines += ["None."]
    else:
        # Fixed-prefix text lines and JSON escapes keep input out of Markdown markup.
        lines.append("```text")
        for row in result["findings"]:
            path = " " + json.dumps(row["path"], ensure_ascii=True) if "path" in row else ""
            lines.append(f"{row['level'].upper()} {row['code']}{path}")
        lines.append("```")
    return "\n".join(lines) + "\n"
