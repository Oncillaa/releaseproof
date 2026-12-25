![ReleaseProof — Oncilla Digital Archive, illustrative cover](docs/brand/cover.jpg)

**[Interactive sample report](https://oncillaa.github.io/releaseproof/index.html)** · **[Download release v1.0.0](https://github.com/Oncillaa/releaseproof/releases/tag/v1.0.0)** · [CI tests](https://github.com/Oncillaa/releaseproof/actions/workflows/test.yml)

# ReleaseProof

**Know what shipped. Check the ZIP before anyone opens it.**

ReleaseProof is a local, dependency-free release check for Python 3.10 and later.
It answers two separate questions: **Do my files match a trusted manifest?**
and **Does this ZIP declare suspicious paths, entry types, or sizes?**

[Русский README](README.ru.md) · [Example check](examples/verify-report.md) · [MIT](LICENSE)

| Check | What you get |
|---|---|
| `manifest create` | Sorted JSON with relative paths, byte counts and SHA-256 digests |
| `manifest verify` | Missing, changed, unreadable or unsafe paths with a CI-friendly exit code |
| `zip` | Bounded central-directory checks; no decompression, extraction or member execution |

Use it as a final check for downloads, CI artifacts or AI-assisted builds. No network,
credentials, external services or runtime packages.

## Visual report

![ReleaseProof HTML report from a synthetic ZIP inspected in Chromium](docs/screenshot.png)

Create and open a standalone HTML report, with the same findings and exit status as JSON:

```sh
python -m releaseproof manifest verify --root examples examples/manifest.json --format html > report.html
```

Open `report.html` in a browser. No JavaScript, network requests or external assets.
To reproduce the screenshot (a synthetic ZIP with two ratio warnings; `--strict` intentionally exits 1):

```sh
python examples/make_demo_zip.py demo.zip
python -m releaseproof zip demo.zip --strict --format html > zip-report.html
```

Only relative input paths, the check summary and findings are included; do not share real reports without reviewing paths. HTML does not alter the verification policy.

## Start here

From the repository root, no installation needed:

```sh
python -m releaseproof manifest verify --root examples examples/manifest.json --format markdown
```

For your own release:

```sh
python -m releaseproof zip dist/app.zip --strict --format markdown
python -m releaseproof manifest create --root dist app.zip notes.txt > release-manifest.json
python -m releaseproof manifest verify --root dist release-manifest.json --format json
```

Use `python3` or `py -3` if that's your Python command. On Windows, use PowerShell 7
or cmd.exe for the manifest redirection; Windows PowerShell 5.1 can write UTF-16.
Alternatively, `python -m pip install .` adds a `releaseproof` command.

### CI and audit

Hold the manifest separately from the copy you're checking, or get it through an
independently trusted channel. Generate it after the artifacts are final, not right
before verifying an untrusted download. Paths are explicit, not globs; unlisted
files are outside the check. Reports do not include wall-clock times or local
absolute paths. Use a stable, private build directory while hashing.

| Result | Meaning | Exit |
|---|---|---|
| `pass` | No findings from the selected check | 0 |
| `warn` | A policy caution, e.g. high declared compression ratio | 0; 1 with `--strict` |
| `fail` | A failed integrity check, unsafe metadata, or a hard limit | 1 |
| Command/input error | Invalid arguments, malformed input, unsupported ZIP or read error | 2 |

ZIP defaults: 10,000 entries, 256 MiB per declared expanded member, 1 GiB
declared expanded total, and a ratio warning above 200:1. Customize with
`--max-entries`, `--max-member-bytes`, `--max-total-bytes` and `--max-ratio`.
The parser also caps central-directory metadata at 8 MiB and an individual
member name at 4,096 bytes. Empty names, conflicting directory spellings (including implicit directories), duplicate declared local-header offsets, and inconsistent sizes for unencrypted stored members are rejected. An entry/central-directory limit reports
`scanned: false`; an unsupported/malformed archive does not return a pass.

## What this does not prove

- **Not a malware scanner.** ZIP sizes come from the directory, not actual
  decompression. No member CRCs, data streams, local headers, nested archives
  or path overrides in extra fields are checked. Do not treat `pass` as
  permission to extract or execute an untrusted ZIP.
- Supports classic single-volume ZIP metadata. ZIP64, split archives and
  nonstandard directory layouts are rejected.
- The manifest checks listed bytes, not who made them. It is not a signature,
  attestation, dependency audit or SLSA verifier. For authenticated build
  provenance, see [SLSA: verifying artifacts](https://slsa.dev/spec/v1.2/verifying-artifacts).
- Symlink and reparse-point checks are for ordinary release workspaces, not a
  security boundary against a process concurrently modifying your directory.
  The tool does not change inputs. Redirections above are shell operations.

Run the suite: `python -m unittest discover -s tests -v`.
