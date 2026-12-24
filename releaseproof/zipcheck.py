"""Bounded ZIP central-directory inspection; no member decoding or extraction."""

from __future__ import annotations

import os
import stat
import struct
from bisect import bisect_left
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import BinaryIO

from .core import CheckError, finding, path_issues, portable_key, regular_file, report

EOCD_MAGIC = b"PK\x05\x06"
CENTRAL_MAGIC = b"PK\x01\x02"
ZIP64_LOCATOR = b"PK\x06\x07"
EOCD = struct.Struct("<4s4H2IH")
CENTRAL = struct.Struct("<4s6H3I5H2I")
MAX_CENTRAL = 8 * 1024 * 1024
MAX_COMMENT = 65535
MAX_NAME = 4096
LOCAL_HEADER_MIN = 30
WARN_PATH = {"backslash_path", "noncanonical_path"}


@dataclass(frozen=True)
class Limits:
    entries: int = 10_000
    member_bytes: int = 256 * 1024**2
    total_bytes: int = 1024**3
    ratio: int = 200

    def __post_init__(self):
        if any(type(n) is not int or n < 1 for n in self.__dict__.values()):
            raise ValueError("ZIP limits must be positive integers")


def _exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise CheckError("truncated ZIP metadata")
    return data


def _end_record(stream: BinaryIO, size: int) -> tuple[int, tuple]:
    if size < EOCD.size:
        raise CheckError("not a ZIP archive: end record not found")
    stream.seek(size - EOCD.size)
    tail = _exact(stream, EOCD.size)
    if tail.startswith(EOCD_MAGIC) and tail.endswith(b"\x00\x00"):
        offset = size - EOCD.size
        fields = EOCD.unpack(tail)
    else:
        span = min(size, MAX_COMMENT + EOCD.size)
        stream.seek(size - span)
        tail = _exact(stream, span)
        pos = tail.rfind(EOCD_MAGIC)
        while pos >= 0:
            if len(tail) - pos >= EOCD.size:
                candidate = EOCD.unpack_from(tail, pos)
                if EOCD.size + candidate[-1] == len(tail) - pos:
                    break
            pos = tail.rfind(EOCD_MAGIC, 0, pos)
        if pos < 0:
            raise CheckError("not a supported ZIP archive: end record not found")
        offset = size - span + pos
        fields = candidate
    if offset >= 20:
        stream.seek(offset - 20)
        if _exact(stream, 4) == ZIP64_LOCATOR:
            raise CheckError("ZIP64 archives are not supported")
    return offset, fields


def _zip_rows(stream: BinaryIO, start: int, length: int, count: int):
    stream.seek(start)
    remaining = length
    for _ in range(count):
        if remaining < CENTRAL.size:
            raise CheckError("ZIP entry count or directory size does not match the metadata")
        fields = CENTRAL.unpack(_exact(stream, CENTRAL.size))
        (
            signature, _, _, flags, method, _, _, _, compressed, expanded,
            name_len, extra_len, comment_len, disk, _, attributes, local_offset,
        ) = fields
        if signature != CENTRAL_MAGIC:
            raise CheckError("invalid ZIP central directory entry")
        variable = name_len + extra_len + comment_len
        remaining -= CENTRAL.size + variable
        if remaining < 0:
            raise CheckError("truncated ZIP central directory entry")
        if disk or 0xFFFFFFFF in {compressed, expanded, local_offset}:
            raise CheckError("ZIP64 or split ZIP member metadata is not supported")
        if name_len == 0:
            raise CheckError("empty ZIP member name")
        if name_len > MAX_NAME:
            raise CheckError("ZIP member name exceeds the 4096-byte inspection limit")
        raw = _exact(stream, name_len)
        try:
            name = raw.decode("utf-8" if flags & 0x800 else "cp437")
        except UnicodeDecodeError as error:
            raise CheckError("invalid UTF-8 in ZIP member name") from error
        stream.seek(extra_len + comment_len, os.SEEK_CUR)
        yield name, flags, method, compressed, expanded, attributes, local_offset

    if remaining:
        raise CheckError("ZIP entry count or directory size does not match the metadata")


def inspect_zip(path: Path, limits: Limits = Limits()) -> dict:
    findings = []
    total = 0
    exact_names: set[str] = set()
    destination_names: dict[str, tuple[str, bool]] = {}
    ambiguous_prefixes: set[str] = set()
    directory_rows: list[tuple[str, str, bool, str]] = []
    local_offsets: set[int] = set()
    with regular_file(path) as stream:
        before = os.fstat(stream.fileno())
        eocd_offset, (_, disk, cd_disk, count_disk, count, length, start, _) = _end_record(
            stream, before.st_size
        )
        if disk or cd_disk or count_disk != count:
            raise CheckError("split ZIP archives are not supported")
        if count == 0xFFFF or 0xFFFFFFFF in {length, start}:
            raise CheckError("ZIP64 archives are not supported")
        if start + length != eocd_offset:
            raise CheckError("invalid or nonstandard ZIP central directory offset")
        if count > limits.entries:
            findings.append(finding("fail", "entry_limit"))
        if length > MAX_CENTRAL:
            findings.append(finding("fail", "central_directory_limit"))
        if findings:
            return report(
                "zip", findings, scanned=False, entries_declared=count,
                expanded_bytes_declared=None,
            )
        for name, flags, method, compressed, expanded, attrs, offset in _zip_rows(
            stream, start, length, count
        ):
            total += expanded
            issues = path_issues(name)
            for issue in issues:
                findings.append(finding("warn" if issue in WARN_PATH else "fail", issue, name))
            if name in exact_names:
                findings.append(finding("fail", "duplicate_name", name))
            exact_names.add(name)

            mode = (attrs >> 16) & 0xFFFF
            kind = stat.S_IFMT(mode)
            is_dir = name.endswith(("/", "\\")) or kind == stat.S_IFDIR or bool(attrs & 0x10)
            if kind == stat.S_IFLNK:
                findings.append(finding("fail", "symbolic_link", name))
            elif kind not in {0, stat.S_IFREG, stat.S_IFDIR}:
                findings.append(finding("fail", "special_file", name))
            if is_dir and (expanded or not name.endswith("/")):
                findings.append(finding("warn", "directory_metadata_mismatch", name))
            if not ({"absolute_path", "parent_path"} & issues):
                cleaned = "/".join(
                    part for part in name.replace("\\", "/").split("/")
                    if part not in {"", "."}
                )
                key = portable_key(cleaned)
                if key:
                    # An appended slash keeps portable path-prefix groups contiguous
                    # after sorting, including explicit directory members.
                    directory_rows.append((key + "/", cleaned, is_dir, name))
                    previous = destination_names.get(key)
                    if previous is not None and previous[0] != name:
                        findings.append(finding("fail", "portable_name_collision", name))
                    if previous is not None and previous[1] != is_dir:
                        ambiguous_prefixes.add(key)
                    if previous is None or not is_dir:
                        destination_names[key] = (name, is_dir)
            if expanded > limits.member_bytes:
                findings.append(finding("fail", "member_size_limit", name))
            if expanded > limits.ratio * max(1, compressed):
                findings.append(finding("warn", "compression_ratio_limit", name))
            if flags & 1:
                findings.append(finding("warn", "encrypted_member", name))
            if method == 0 and not flags & 1 and compressed != expanded:
                findings.append(finding("fail", "stored_size_mismatch", name))
            if offset in local_offsets:
                findings.append(finding("fail", "duplicate_local_offset", name))
            local_offsets.add(offset)
            if offset + LOCAL_HEADER_MIN + compressed > start:
                findings.append(finding("fail", "invalid_member_extent", name))
        after = os.fstat(stream.fileno())
        if (
            before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise CheckError("ZIP archive changed during inspection")
    # All rows sharing a portable directory prefix are adjacent within a
    # sorted group. Compare adjacent spellings only: avoids quadratic memory
    # from materializing every ancestor prefix of long member names.
    def directories(row):
        normalized, cleaned, is_dir, _ = row
        key_parts = normalized[:-1].split("/")
        raw_parts = cleaned.split("/")
        if not is_dir:
            key_parts, raw_parts = key_parts[:-1], raw_parts[:-1]
        return zip(key_parts, raw_parts)

    for previous, current in pairwise(sorted(directory_rows)):
        for (old_key, old_name), (new_key, new_name) in zip(directories(previous), directories(current)):
            if old_key != new_key:
                break
            if old_name != new_name:
                findings.append(finding("fail", "portable_directory_collision", current[3]))
                break
    keys = sorted(destination_names)
    for key in keys:
        if not destination_names[key][1]:
            prefix = key + "/"
            candidate = bisect_left(keys, prefix)
            if candidate < len(keys) and keys[candidate].startswith(prefix):
                ambiguous_prefixes.add(key)
    for key in ambiguous_prefixes:
        findings.append(finding("fail", "file_directory_conflict", destination_names[key][0]))
    if total > limits.total_bytes:
        findings.append(finding("fail", "total_size_limit"))
    return report("zip", findings, scanned=True, entries_declared=count, expanded_bytes_declared=total)
