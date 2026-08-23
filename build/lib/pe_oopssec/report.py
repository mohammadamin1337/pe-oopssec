"""Report generation: terminal text, JSON, CSV, HTML."""

from __future__ import annotations

import csv
import html as htmllib
import io
import json
from typing import List

from .findings import AnalysisResult, SEVERITY_ORDER

RISK_COLORS = {"CRITICAL": "#c0392b", "HIGH": "#e67e22", "MEDIUM": "#f1c40f",
               "LOW": "#3498db", "CLEAN": "#2ecc71"}
SEV_ROW_COLORS = {"critical": "#fdecea", "high": "#fef0e6", "medium": "#fdf7dd",
                  "low": "#eaf3fb", "info": "#f4f4f4"}


def _fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n} B"


def render_terminal(result: AnalysisResult, verbose: bool = False,
                    quiet: bool = False) -> str:
    counts = result.counts()
    lines = []
    lines.append("PE-OopsSec")
    lines.append("=" * 10)
    lines.append(f"File: {result.file_path}")
    if result.errors:
        lines.append(f"Errors: {'; '.join(result.errors)}")
    lines.append(f"Architecture: {result.architecture}"
                 + (" (DLL)" if result.is_dll else "")
                 + (" (.NET)" if result.is_dotnet else ""))
    lines.append(f"Size: {_fmt_size(result.file_size)}")
    if result.compile_timestamp:
        lines.append(f"Compiled: {result.compile_timestamp}")
    lines.append(f"SHA256: {result.sha256}")
    if not result.errors and not result.findings and result.architecture == "unknown":
        lines.append("Not a PE file — nothing to analyze.")
    lines.append(f"OPSEC Risk: {result.risk_level} (score {result.risk_score}/100)")
    for sev in SEVERITY_ORDER:
        lines.append(f"{sev.value.capitalize():<9}: {counts[sev]}")

    if not quiet:
        limit = None if verbose else 20
        shown = 0
        for f in result.sorted_findings():
            if limit is not None and shown >= limit:
                lines.append(f"... {len(result.findings) - limit} more findings "
                             f"(use --verbose to show all)")
                break
            shown += 1
            lines.append("")
            lines.append(f"[{f.severity.value.upper()}] {f.type}"
                         + (" (heuristic)" if f.source != "confirmed" else ""))
            lines.append(f"Value: {f.value}")
            loc = f.location
            if f.section:
                loc += f" / section {f.section}"
            if f.offset is not None:
                loc += f" / offset 0x{f.offset:x}"
            if f.rva is not None:
                loc += f" / rva 0x{f.rva:x}"
            lines.append(f"Location: {loc}")
            lines.append(f"Reason: {f.reason}")
            lines.append(f"Fix: {f.remediation}")
    return "\n".join(lines)


def render_json(results: List[AnalysisResult], indent: int = 2) -> str:
    return json.dumps({"tool": "pe-oopssec", "version": "1.0.0",
                       "results": [r.to_dict() for r in results]}, indent=indent)


def render_csv(results: List[AnalysisResult]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["file", "severity", "type", "value", "location", "section",
                "offset", "rva", "source", "confidence", "reason", "remediation"])
    for r in results:
        for f in r.sorted_findings():
            w.writerow([r.file_path, f.severity.value, f.type, f.value,
                        f.location, f.section or "",
                        hex(f.offset) if f.offset is not None else "",
                        hex(f.rva) if f.rva is not None else "",
                        f.source, f.confidence, f.reason, f.remediation])
    return buf.getvalue()


def render_html(results: List[AnalysisResult]) -> str:
    rows = []
    for r in results:
        counts = r.counts()
        rows.append(f"""
<section class="file">
<h2>{htmllib.escape(r.file_path)}</h2>
<table class="meta">
<tr><th>Architecture</th><td>{htmllib.escape(r.architecture)}{' (DLL)' if r.is_dll else ''}{' (.NET)' if r.is_dotnet else ''}</td></tr>
<tr><th>Size</th><td>{_fmt_size(r.file_size)}</td></tr>
<tr><th>Compiled</th><td>{htmllib.escape(r.compile_timestamp or 'n/a')}</td></tr>
<tr><th>SHA-256</th><td><code>{r.sha256}</code></td></tr>
<tr><th>Sections</th><td>{htmllib.escape(', '.join(r.sections))}</td></tr>
<tr><th>OPSEC Risk</th><td><span class="risk" style="background:{RISK_COLORS.get(r.risk_level, '#999')}">{r.risk_level} ({r.risk_score}/100)</span></td></tr>
<tr><th>Counts</th><td>{' &nbsp; '.join(f'{s.value}: {counts[s]}' for s in SEVERITY_ORDER)}</td></tr>
</table>
<table class="findings">
<tr><th>Severity</th><th>Type</th><th>Value</th><th>Location</th><th>Reason</th><th>Remediation</th></tr>""")
        for f in r.sorted_findings():
            loc = htmllib.escape(f.location)
            if f.offset is not None:
                loc += f"<br/>offset 0x{f.offset:x}"
            if f.rva is not None:
                loc += f"<br/>rva 0x{f.rva:x}"
            rows.append(
                f'<tr class="{f.severity.value}"><td>{f.severity.value}</td>'
                f"<td>{htmllib.escape(f.type)}</td>"
                f"<td><code>{htmllib.escape(f.value[:300])}</code></td>"
                f"<td>{loc}</td><td>{htmllib.escape(f.reason)}</td>"
                f"<td>{htmllib.escape(f.remediation)}</td></tr>")
        rows.append("</table></section>")
        if r.errors:
            rows.append(f'<p class="error">Errors: {htmllib.escape("; ".join(r.errors))}</p>')

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>PE-OopsSec Report</title>
<style>
body {{ font-family: -apple-system, 'Segoe UI', sans-serif; margin: 2rem; background: #fafafa; color: #222; }}
h1 {{ border-bottom: 2px solid #333; padding-bottom: .3rem; }}
section.file {{ background: #fff; border: 1px solid #ddd; border-radius: 8px; padding: 1rem 1.5rem; margin-bottom: 2rem; }}
table {{ border-collapse: collapse; width: 100%; margin-top: .5rem; }}
th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #e5e5e5; vertical-align: top; }}
table.meta th {{ width: 120px; color: #666; }}
table.findings th {{ background: #efefef; }}
tr.critical td:first-child {{ color: #c0392b; font-weight: bold; }}
tr.high td:first-child {{ color: #e67e22; font-weight: bold; }}
tr.medium td:first-child {{ color: #b7950b; }}
tr.low td:first-child {{ color: #2471a3; }}
tr.info td:first-child {{ color: #777; }}
tr.critical {{ background: {SEV_ROW_COLORS['critical']}; }}
tr.high {{ background: {SEV_ROW_COLORS['high']}; }}
.risk {{ color: #fff; padding: 2px 10px; border-radius: 12px; font-weight: bold; }}
code {{ background: #f0f0f0; padding: 1px 4px; border-radius: 3px; word-break: break-all; }}
.error {{ color: #c0392b; }}
</style></head><body>
<h1>PE-OopsSec — OPSEC Analysis Report</h1>
{''.join(rows)}
<p style="color:#999">Generated by PE-OopsSec 1.0.0 — read-only static analysis; the analyzed files were never executed.</p>
</body></html>"""


def write_report(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
