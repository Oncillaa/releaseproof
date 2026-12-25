from __future__ import annotations

import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from releaseproof.core import CheckError, json_text, markdown_text, path_issues
from releaseproof.manifest import create_manifest, verify_manifest
from releaseproof.zipcheck import Limits, inspect_zip

PROJECT = Path(__file__).resolve().parents[1]


def codes(result):
    return {item["code"] for item in result["findings"]}


class LocalTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.root = self.temp / "build"
        self.root.mkdir()
        self.manifest_path = self.temp / "manifest.json"
        self.bundle = self.temp / "bundle.zip"

    def file(self, name, data=b"abc"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def snapshot(self, *names):
        result = create_manifest(self.root, list(names))
        self.manifest_path.write_text(json_text(result), encoding="utf-8")
        return result

    def make_zip(self, *rows, comment=b"", compression=zipfile.ZIP_STORED):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            with zipfile.ZipFile(self.bundle, "w", compression=compression) as archive:
                archive.comment = comment
                for name, data in rows:
                    if isinstance(name, str) and "\\" in name:
                        # ZipInfo's constructor normalizes platform path separators.
                        # Assign the test's raw archive name after construction so
                        # this deliberately unusual central-directory name exists
                        # on Windows as well as on POSIX. No member is extracted.
                        info = zipfile.ZipInfo(name.replace("\\", "/"))
                        info.filename = info.orig_filename = name
                        info.compress_type = compression
                        archive.writestr(info, data)
                    else:
                        archive.writestr(name, data)
        return self.bundle

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-m", "releaseproof", *map(str, args)],
            cwd=PROJECT, capture_output=True, text=True, check=False,
        )

    def assert_link(self, path, destination, directory=False):
        try:
            path.symlink_to(destination, target_is_directory=directory)
        except (NotImplementedError, OSError):
            self.skipTest("symlinks are not available")


class ManifestTest(LocalTest):
    def test_roundtrip_known_sha_and_sorted(self):
        self.file("z.bin", b"")
        self.file("docs/é.txt")
        manifest = self.snapshot("z.bin", "docs/é.txt")
        self.assertEqual(manifest["artifacts"][0]["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(json_text(manifest), json_text(create_manifest(self.root, ["docs/é.txt", "z.bin"])))
        result = verify_manifest(self.root, self.manifest_path)
        self.assertEqual(result["summary"], {"expected": 2, "matched": 2})
        self.assertEqual(result["risk"], "pass")

    def test_same_size_content_changed(self):
        data = self.file("a")
        self.snapshot("a")
        data.write_bytes(b"abd")
        self.assertEqual(codes(verify_manifest(self.root, self.manifest_path)), {"sha256_mismatch"})

    def test_size_changed_and_missing(self):
        data = self.file("a")
        removed = self.file("b")
        self.snapshot("a", "b")
        data.write_bytes(b"abcd")
        removed.unlink()
        self.assertEqual(codes(verify_manifest(self.root, self.manifest_path)), {"size_mismatch", "artifact_missing"})

    def test_unlisted_files_not_claimed(self):
        self.file("a")
        self.snapshot("a")
        self.file("extra")
        self.assertEqual(verify_manifest(self.root, self.manifest_path)["summary"], {"expected": 1, "matched": 1})

    def test_manifest_rejects_noncanonical_names_before_opening(self):
        for name in ("", "a/", "a//b", "a/../b", "/a", "C:a", "a\\b", "a:stream", "NUL.txt", "b\x00"):
            with self.subTest(name=name), self.assertRaises(CheckError):
                create_manifest(self.root, [name])

    def test_duplicate_and_case_collision(self):
        for names in (["a", "a"], ["A", "a"], ["caf\u00e9", "cafe\u0301"]):
            with self.subTest(names=names), self.assertRaises(CheckError):
                create_manifest(self.root, names)

    def test_final_link_and_parent_link_are_not_hashed(self):
        target = self.file("a")
        self.assert_link(self.root / "link", target)
        self.assert_link(self.root / "dirlink", self.root, directory=True)
        for name in ("link", "dirlink/a"):
            with self.subTest(name=name), self.assertRaises(CheckError):
                create_manifest(self.root, [name])

    def test_replaced_link_is_flagged_on_verify(self):
        data = self.file("a")
        other = self.file("other")
        self.snapshot("a")
        data.unlink()
        self.assert_link(data, other)
        self.assertEqual(codes(verify_manifest(self.root, self.manifest_path)), {"artifact_unreadable_or_unsafe"})

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO requires POSIX")
    def test_fifo_is_rejected(self):
        os.mkfifo(self.root / "pipe")
        with self.assertRaises(CheckError):
            create_manifest(self.root, ["pipe"])

    def test_duplicate_json_keys_and_schema_boolean(self):
        for raw in ('{"schema":1,"schema":1}', '{"schema":true,"algorithm":"sha256","artifacts":[]}'):
            self.manifest_path.write_text(raw, encoding="utf-8")
            with self.subTest(raw=raw), self.assertRaises(CheckError):
                verify_manifest(self.root, self.manifest_path)

    def test_untrusted_manifest_paths_are_rejected(self):
        self.file("a")
        result = self.snapshot("a")
        result["artifacts"][0]["path"] = "../a"
        self.manifest_path.write_text(json_text(result), encoding="utf-8")
        with self.assertRaises(CheckError):
            verify_manifest(self.root, self.manifest_path)

    def test_utf8_bom_is_supported(self):
        self.file("a")
        manifest = self.snapshot("a")
        self.manifest_path.write_text(json_text(manifest), encoding="utf-8-sig")
        self.assertEqual(verify_manifest(self.root, self.manifest_path)["risk"], "pass")

    def test_cli_preserves_exit_codes(self):
        data = self.file("a")
        artifact = self.cli("manifest", "create", "--root", self.root, "a")
        self.assertEqual(artifact.returncode, 0)
        self.manifest_path.write_text(artifact.stdout, encoding="utf-8")
        self.assertEqual(self.cli("manifest", "verify", "--root", self.root, self.manifest_path).returncode, 0)
        data.write_bytes(b"worse")
        self.assertEqual(self.cli("manifest", "verify", "--root", self.root, self.manifest_path).returncode, 1)
        self.manifest_path.write_text("{", encoding="utf-8")
        self.assertEqual(self.cli("manifest", "verify", "--root", self.root, self.manifest_path).returncode, 2)


class ZipTest(LocalTest):
    def test_clean_zip_and_deterministic_reports(self):
        self.make_zip(("release/", b""), ("release/заметки.txt", b"demo"), comment=b"release notes")
        file_list = sorted(self.temp.iterdir())
        before = self.bundle.read_bytes()
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("member opened")), patch.object(
            zipfile.ZipFile, "extract", side_effect=AssertionError("archive extracted")
        ), patch.object(zipfile.ZipFile, "extractall", side_effect=AssertionError("archive extracted")):
            first = inspect_zip(self.bundle)
        self.assertEqual(first["risk"], "pass")
        self.assertEqual(first["summary"]["expanded_bytes_declared"], 4)
        self.assertEqual(json_text(first), json_text(inspect_zip(self.bundle)))
        self.assertEqual(markdown_text(first), markdown_text(inspect_zip(self.bundle)))
        self.assertEqual(before, self.bundle.read_bytes())
        self.assertEqual(file_list, sorted(self.temp.iterdir()))

    def test_empty_zip(self):
        self.make_zip()
        self.assertEqual(inspect_zip(self.bundle)["summary"]["entries_declared"], 0)

    def test_path_findings_with_inert_placeholder_names(self):
        self.make_zip(("../placeholder", b""), ("/placeholder", b""), ("C:placeholder", b""),
                      ("folder\\placeholder", b""), ("NUL.txt", b""))
        result = inspect_zip(self.bundle)
        self.assertEqual(result["risk"], "fail")
        self.assertEqual(codes(result), {"absolute_path", "parent_path", "backslash_path", "nonportable_path"})

    def test_special_entries_and_portable_collisions(self):
        symlink = zipfile.ZipInfo("link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        fifo = zipfile.ZipInfo("pipe")
        fifo.create_system = 3
        fifo.external_attr = (stat.S_IFIFO | 0o600) << 16
        self.make_zip((symlink, b"placeholder"), (fifo, b""), ("notes", b""), ("notes", b""),
                      ("NOTES", b""), ("notes/more", b""))
        self.assertEqual(codes(inspect_zip(self.bundle)), {
            "symbolic_link", "special_file", "duplicate_name", "portable_name_collision",
            "file_directory_conflict",
        })

    def test_portable_directory_collision_in_implicit_and_explicit_prefixes(self):
        for names in (
            ("dir/file1", "DIR/file2"),
            ("parent/café/x", "parent/cafe\u0301/y"),
            ("dir/", "DIR/child"),
            ("parent/A/child", "parent/a/other"),
        ):
            with self.subTest(names=names):
                self.make_zip(*((name, b"") for name in names))
                result = inspect_zip(self.bundle)
                self.assertEqual(result["risk"], "fail")
                self.assertIn("portable_directory_collision", codes(result))
        self.make_zip(("dir/", b""), ("dir/a", b""), ("dir/b", b""),
                      ("dir-other/one", b""), ("dir-other/two", b""))
        self.assertEqual(inspect_zip(self.bundle)["risk"], "pass")

    def test_empty_central_filename_is_malformed(self):
        data = bytearray(self.make_zip(("a", b"")).read_bytes())
        central = struct.unpack_from("<I", data, len(data) - 22 + 16)[0]
        # Shift the one filename byte into the extra-field length; preserve
        # the central-directory extent, so the name check must catch it.
        struct.pack_into("<HH", data, central + 28, 0, 1)
        self.bundle.write_bytes(data)
        with self.assertRaisesRegex(CheckError, "empty ZIP member name"):
            inspect_zip(self.bundle)
        self.assertEqual(self.cli("zip", self.bundle).returncode, 2)

    def test_stored_unencrypted_mismatched_sizes_fail(self):
        data = bytearray(self.make_zip(("a", b"xyz")).read_bytes())
        central = struct.unpack_from("<I", data, len(data) - 22 + 16)[0]
        struct.pack_into("<I", data, central + 24, 4)
        self.bundle.write_bytes(data)
        result = inspect_zip(self.bundle)
        self.assertEqual(result["risk"], "fail")
        self.assertIn("stored_size_mismatch", codes(result))
        self.assertEqual(self.cli("zip", self.bundle).returncode, 1)

    def test_duplicate_local_header_offset_is_malformed(self):
        data = bytearray(self.make_zip(("a", b"x"), ("b", b"y")).read_bytes())
        central = struct.unpack_from("<I", data, len(data) - 22 + 16)[0]
        second = central + 46 + sum(struct.unpack_from("<HHH", data, central + 28))
        first_offset = struct.unpack_from("<I", data, central + 42)[0]
        struct.pack_into("<I", data, second + 42, first_offset)
        self.bundle.write_bytes(data)
        result = inspect_zip(self.bundle)
        self.assertEqual(result["risk"], "fail")
        self.assertIn("duplicate_local_offset", codes(result))
        self.assertEqual(self.cli("zip", self.bundle).returncode, 1)

    def test_dot_segments_cause_portable_collisions(self):
        self.make_zip(("a.txt", b""), ("./a.txt", b""))
        self.assertEqual(codes(inspect_zip(self.bundle)), {"portable_name_collision", "noncanonical_path"})

    def test_size_limits_and_ratio(self):
        self.make_zip(("a", b"x" * 100), ("b", b"y" * 100), compression=zipfile.ZIP_DEFLATED)
        result = inspect_zip(self.bundle, Limits(entries=2, member_bytes=10, total_bytes=199, ratio=3))
        self.assertEqual(codes(result), {"member_size_limit", "total_size_limit", "compression_ratio_limit"})
        self.assertEqual(result["summary"]["entries_declared"], 2)

    def test_entry_limit_stops_before_row_scan(self):
        self.make_zip(("a", b""), ("b", b""))
        with patch("releaseproof.zipcheck._zip_rows", side_effect=AssertionError("limit bypassed")):
            result = inspect_zip(self.bundle, Limits(entries=1))
        self.assertEqual(codes(result), {"entry_limit"})
        self.assertFalse(result["summary"]["scanned"])

    def test_central_directory_limit_stops_before_row_scan(self):
        self.make_zip(("a", b""))
        with patch("releaseproof.zipcheck.MAX_CENTRAL", 16):
            result = inspect_zip(self.bundle)
        self.assertEqual(codes(result), {"central_directory_limit"})
        self.assertFalse(result["summary"]["scanned"])

    def test_invalid_archive_and_truncation(self):
        archived = self.make_zip(("a", b"x")).read_bytes()
        for data in (b"not a ZIP", archived[:-1]):
            self.bundle.write_bytes(data)
            with self.assertRaises(CheckError):
                inspect_zip(self.bundle)

    def test_bad_declared_count_is_rejected(self):
        data = bytearray(self.make_zip(("a", b"")).read_bytes())
        struct.pack_into("<HH", data, len(data) - 22 + 8, 0, 0)
        self.bundle.write_bytes(data)
        with self.assertRaisesRegex(CheckError, "count"):
            inspect_zip(self.bundle)

    def test_zip64_and_split_archives_are_rejected(self):
        original = self.make_zip(("a", b"")).read_bytes()
        for offset, value, reason in ((4, 1, "split"), (8, 0xFFFF, "ZIP64")):
            with self.subTest(reason=reason):
                data = bytearray(original)
                struct.pack_into("<H", data, len(data) - 22 + offset, value)
                if reason == "ZIP64":
                    struct.pack_into("<H", data, len(data) - 22 + 10, value)
                self.bundle.write_bytes(data)
                with self.assertRaisesRegex(CheckError, reason):
                    inspect_zip(self.bundle)

    def test_control_characters_and_markdown_are_inert(self):
        self.make_zip(("name\n```<b>\x1b", b""))
        result = inspect_zip(self.bundle)
        self.assertIn("unsafe_path_character", codes(result))
        output = markdown_text(result)
        self.assertEqual(sum(line.startswith("```") for line in output.splitlines()), 2)
        self.assertNotIn("\x1b", output)
        self.assertIn("\\n", output)

    def test_backslash_fixture_survives_windows_name_normalization(self):
        # Exercise ZipInfo's separator normalization even on a POSIX host.
        with patch("zipfile.os.sep", "\\"):
            data = self.make_zip(("folder\\file", b"")).read_bytes()
        central = struct.unpack_from("<I", data, len(data) - 22 + 16)[0]
        name_len = struct.unpack_from("<H", data, central + 28)[0]
        self.assertEqual(data[central + 46:central + 46 + name_len], b"folder\\file")
        self.assertEqual(codes(inspect_zip(self.bundle)), {"backslash_path"})

    def test_strict_warnings_are_an_optional_gate(self):
        self.make_zip(("folder\\file", b""))
        normal = self.cli("zip", self.bundle)
        strict = self.cli("zip", self.bundle, "--strict", "--format", "markdown")
        self.assertEqual(normal.returncode, 0)
        self.assertEqual(json.loads(normal.stdout)["risk"], "warn")
        self.assertEqual(strict.returncode, 1)
        self.assertIn("**Result:** WARN", strict.stdout)


if __name__ == "__main__":
    unittest.main()
