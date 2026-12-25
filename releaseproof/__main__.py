"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .core import CheckError, json_text, markdown_text
from .manifest import create_manifest, verify_manifest
from .html_report import html_text
from .zipcheck import Limits, inspect_zip


def _positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def _report_options(command: argparse.ArgumentParser):
    command.add_argument("--format", choices=("json", "markdown", "html"), default="json")
    command.add_argument("--strict", action="store_true", help="exit 1 for warnings as well as failures")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="releaseproof",
        description="Check local release integrity and ZIP metadata without extracting or executing artifacts.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    manifest = commands.add_parser("manifest", help="create or verify a SHA-256 manifest")
    manifest_commands = manifest.add_subparsers(dest="operation", required=True)
    create = manifest_commands.add_parser("create", help="emit a manifest for explicitly listed files")
    create.add_argument("--root", type=Path, default=Path("."))
    create.add_argument("artifacts", nargs="+", metavar="RELATIVE_FILE")
    verify = manifest_commands.add_parser("verify", help="check the files listed in a manifest")
    verify.add_argument("--root", type=Path, default=Path("."))
    verify.add_argument("manifest", type=Path)
    _report_options(verify)

    archive = commands.add_parser("zip", help="inspect a supported ZIP central directory")
    archive.add_argument("archive", type=Path)
    defaults = Limits()
    archive.add_argument("--max-entries", type=_positive, default=defaults.entries)
    archive.add_argument("--max-member-bytes", type=_positive, default=defaults.member_bytes)
    archive.add_argument("--max-total-bytes", type=_positive, default=defaults.total_bytes)
    archive.add_argument("--max-ratio", type=_positive, default=defaults.ratio)
    _report_options(archive)
    return parser


def main(argv: list[str] | None = None) -> int:
    options = build_parser().parse_args(argv)
    try:
        if options.command == "manifest" and options.operation == "create":
            sys.stdout.write(json_text(create_manifest(options.root, options.artifacts)))
            return 0
        if options.command == "manifest":
            result = verify_manifest(options.root, options.manifest)
        else:
            limits = Limits(options.max_entries, options.max_member_bytes, options.max_total_bytes, options.max_ratio)
            result = inspect_zip(options.archive, limits)
    except (CheckError, OSError, RuntimeError) as error:
        # Keep raw terminal controls (including those in OS path errors) off stderr.
        message = str(error).encode("unicode_escape").decode("ascii")
        print(f"releaseproof: {message}", file=sys.stderr)
        return 2
    exit_code = int(result["risk"] == "fail" or (options.strict and result["risk"] == "warn"))
    if options.format == "html":
        sys.stdout.write(html_text(result, exit_code))
    else:
        sys.stdout.write(markdown_text(result) if options.format == "markdown" else json_text(result))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
