"""Self-contained, offline HTML presentation of a completed local check."""
from __future__ import annotations

from html import escape


STYLE = r"""*{box-sizing:border-box} :root{color-scheme:dark;--bg:#0a0e16;--panel:#111a29;--line:#25354b;--muted:#91a4be;--text:#eaf1fa;--blue:#59a5fa;--red:#ff8b93;--amber:#f6cb77;--green:#73dcb0}
html{min-width:0} body{margin:0;background:var(--bg);color:var(--text);font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;line-height:1.55;font-size:15px} header{border-bottom:1px solid var(--line);background:#0d1420}.shell{max-width:1180px;width:calc(100% - 64px);margin:0 auto}.top{min-height:64px;display:flex;align-items:center;justify-content:space-between;gap:12px}.brand{display:flex;gap:12px;align-items:center;font-size:14px;font-weight:650;letter-spacing:-.02em}.mark{width:26px;height:26px;display:grid;place-items:center;border:1px solid #416998;background:#152940;color:var(--blue);font:700 13px ui-monospace,monospace}.subbrand{color:var(--muted);font:600 10px ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.13em;text-transform:uppercase}.local{color:var(--muted);font-size:12px;display:flex;align-items:center;gap:7px}.local:before{content:"";background:var(--green);width:7px;height:7px;border-radius:50%} main{padding:42px 0 42px}.hero{display:flex;align-items:flex-end;justify-content:space-between;gap:22px;margin-bottom:26px}.eyebrow{color:var(--blue);font:600 11px ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.13em;text-transform:uppercase;margin:0 0 10px}h1{font-size:clamp(28px,4vw,42px);letter-spacing:-.045em;line-height:1.15;margin:0 0 9px;font-weight:650}p{margin:0} .intro{color:var(--muted);max-width:700px}.status{border:1px solid currentColor;display:inline-flex;align-items:center;gap:8px;white-space:nowrap;letter-spacing:.1em;text-transform:uppercase;font:700 12px ui-monospace,SFMono-Regular,Consolas,monospace;padding:9px 13px;background:#101b2c}.status:before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor} .tone-fail{color:var(--red)} .tone-warn{color:var(--amber)} .tone-pass{color:var(--green)} .tone-info{color:var(--blue)} .metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(150px,100%),1fr));gap:10px;margin-bottom:30px}.metric{border:1px solid var(--line);background:var(--panel);padding:17px 18px;min-width:0}.metric small{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.08em;font-weight:600}.metric strong{display:block;font:600 clamp(23px,3vw,34px)/1.2 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:-.05em;margin-top:8px;overflow-wrap:anywhere}.heading{display:flex;justify-content:space-between;align-items:baseline;gap:12px;margin:0 0 10px} h2{margin:0;font-size:17px;letter-spacing:-.02em;font-weight:650}.subtext{font-size:12px;color:var(--muted)} .panel{border:1px solid var(--line);background:var(--panel);min-width:0}.row{display:grid;grid-template-columns:104px minmax(0,1.35fr) minmax(0,1fr);gap:14px;padding:15px 18px;align-items:start;border-top:1px solid var(--line);min-width:0}.row:first-child{border-top:none}.rowhead{background:#151f2f;font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);font-weight:600}.badge{display:inline-block;font:700 11px ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.04em;border:1px solid currentColor;padding:5px 8px;white-space:nowrap}.code{font:600 12px ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere;display:block;margin:0 0 4px;color:#c5ddff}.detail{font-size:13px;color:var(--muted);overflow-wrap:anywhere}.path{font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;color:#d4e4f9;overflow-wrap:anywhere;display:block;margin:2px 0}.empty{padding:26px 18px;display:flex;align-items:center;gap:12px}.empty strong{display:block;font-size:15px}.empty p{color:var(--muted);font-size:13px}.section{margin-bottom:26px}.twocol{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px}.list{padding:13px 18px;list-style:none;margin:0}.list li{padding:6px 0;border-bottom:1px solid #223044}.list li:last-child{border:none}.notice{border-left:2px solid var(--blue);padding:12px 15px;background:#141e2e;color:#b1c2d7;font-size:13px;overflow-wrap:anywhere}.notice strong{color:var(--text)}footer{color:var(--muted);padding:18px 0;border-top:1px solid var(--line);font-size:11px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px}code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
@media(max-width:780px){.shell{width:calc(100% - 36px)}main{padding-top:27px}.hero{align-items:flex-start;flex-direction:column;gap:12px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr));margin-bottom:22px}.metric{padding:12px 14px}.twocol{grid-template-columns:1fr}.row{grid-template-columns:1fr;gap:7px;padding:14px}.rowhead{display:none}.top{min-height:54px}.brand{gap:7px}.subbrand{display:none}.local{font-size:11px}.heading{align-items:flex-start}.path{font-size:11px}}
@media print{body{background:white;color:black}.panel,.metric,.notice,header,.rowhead{background:white;color:black}.detail,.intro,.subtext,.local,.path,.code,.notice,.notice strong,.metric small{color:#222}.status{background:white} .shell{width:95%}.row{break-inside:avoid}.metric{break-inside:avoid}}
"""


def text(value: object) -> str:
    # Escape HTML and expose non-printing characters without rendering them.
    clean = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))
    return escape(clean, quote=True)


def metric(label: str, value: object, tone: str = "") -> str:
    return f'<div class="metric"><small>{text(label)}</small><strong class="{tone}">{text(value)}</strong></div>'


def frame(name: str, monogram: str, content: str, footer: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">'
        f'<title>{text(name)} · Report</title><style>{STYLE}</style></head><body>'
        '<header><div class="shell top"><div class="brand">'
        f'<span class="mark" aria-hidden="true">{text(monogram)}</span>{text(name)}'
        '<span class="subbrand">/ Oncilla tools</span></div><div class="local">Local report</div></div></header>'
        f'<main class="shell">{content}</main><footer class="shell"><span>{text(footer)}</span>'
        '<span>Offline · No external assets</span></footer></body></html>\n'
    ).encode("ascii", "xmlcharrefreplace").decode("ascii")


_TONES = {"fail": "tone-fail", "warn": "tone-warn", "pass": "tone-pass"}
_HINTS = {
    "artifact_missing": "A listed artifact is absent.",
    "artifact_unreadable_or_unsafe": "A listed artifact could not be read safely.",
    "size_mismatch": "The file size differs from the trusted manifest.",
    "sha256_mismatch": "The file digest differs from the trusted manifest.",
    "compression_ratio_limit": "Declared expansion exceeds the configured ratio warning.",
    "encrypted_member": "This entry is marked as encrypted.",
    "portable_name_collision": "Names may conflict when extracted on another filesystem.",
    "entry_limit": "The configured entry count was exceeded.",
    "central_directory_limit": "Central directory metadata exceeds the size limit.",
    "member_size_limit": "Declared member expansion exceeds the size limit.",
    "total_size_limit": "Total declared expansion exceeds the size limit.",
}


def html_text(result: dict, exit_code: int) -> str:
    """Render precisely the checked summary and findings, not raw archive data."""
    check = result["check"]
    manifest = check == "manifest"
    risk = result["risk"]
    summary = result["summary"]
    findings = result["findings"]
    heading = "Artifact integrity" if manifest else "ZIP metadata inspection"
    explanation = ("Compare listed artifact bytes with an independently trusted SHA-256 manifest."
                   if manifest else "Inspect the central directory without opening or extracting archive members.")
    labels = {"matched": "Artifacts matched", "expected": "Artifacts expected", "scanned": "Scanned",
              "entries_declared": "Entries declared", "expanded_bytes_declared": "Expanded bytes declared"}
    summary_cards = []
    for key in ("expected", "matched", "entries_declared", "expanded_bytes_declared", "scanned"):
        if key in summary:
            value = summary[key]
            shown = ("Yes" if value else "No") if isinstance(value, bool) else f"{value:,}"
            summary_cards.append(metric(labels[key], shown))
    summary_cards += [metric("Failures", sum(f["level"] == "fail" for f in findings), "tone-fail"),
                      metric("Warnings", sum(f["level"] == "warn" for f in findings), "tone-warn"),
                      metric("Exit status", exit_code, _TONES[risk])]
    content = (f'<section class="hero"><div><p class="eyebrow">Report / {text(check)}</p>'
               f'<h1>{heading}</h1><p class="intro">{explanation}</p></div>'
               f'<span class="status {_TONES[risk]}">{text(risk.upper())}</span></section>'
               f'<section class="metrics" aria-label="Summary">{"".join(summary_cards)}</section>')
    rows = []
    for finding in findings:
        code = finding["code"]
        level = finding["level"]
        explanation = _HINTS.get(code, "Review the reported metadata or integrity condition.")
        rows.append(f'<div class="row"><div><span class="badge {_TONES[level]}">{text(level.upper())}</span></div>'
                    f'<div><span class="code">{text(code)}</span><p class="detail">{text(explanation)}</p></div>'
                    f'<div><span class="path">{text(finding.get("path", "—"))}</span></div></div>')
    if rows:
        body = '<div class="row rowhead"><span>Level</span><span>Rule / condition</span><span>Artifact or entry</span></div>' + ''.join(rows)
    else:
        body = ('<div class="empty"><span class="status tone-pass">Clear</span><div>'
                '<strong>No findings</strong><p>No conditions were flagged by this selected check.</p></div></div>')
    content += (f'<section class="section"><div class="heading"><h2>Findings</h2>'
                f'<span class="subtext">{len(findings)} reported</span></div><div class="panel">{body}</div></section>')
    content += f'<aside class="notice"><strong>Scope:</strong> {text(result["scope"])} A pass is not permission to extract or execute an untrusted ZIP.</aside>'
    return frame("ReleaseProof", "RP", content, f"Report schema {result['schema']} · {check} check · exit {exit_code}")
