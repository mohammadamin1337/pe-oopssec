# PE-OopsSec

**Static PE OPSEC analyzer** — find out what your Windows binaries leak about you.

> *What information about my development environment, build process, project, or local
> system could someone learn by inspecting this PE file?*

PE-OopsSec answers that question. It is a **read-only** static analyzer: it never
executes, patches, or modifies the analyzed file. It parses PE structure, extracts
ASCII and UTF-16LE strings, and runs a pluggable rule engine that reports every
potentially sensitive artifact — with severity, exact location, reasoning, and a
remediation hint.

## What it detects

- `C:\Users\<name>\...` paths (critical when they include project/build directories)
- PDB paths (Debug Directory / CodeView and stray string references)
- Unix home paths from cross-platform builds (`/home/user/...`)
- Developer usernames, machine names (UNC paths, `DESKTOP-XXXXXXX` patterns)
- Source filenames and project directory structures
- Rich Header toolchain fingerprints (VS version, build numbers)
- Debug directories, diagnostic/assert/traceback strings
- Version-resource metadata (Company, Copyright, OriginalFilename, …)
- URLs, domains (incl. `.corp`/`.local`), emails, IPs
- Git/SVN artifacts and repo URLs
- IDE artifacts, toolchain/SDK paths, temp dirs
- Credential-like strings (AWS keys, GitHub tokens, PEM blobs, keywords)
- Packed/protected sections (name + entropy heuristics)
- Overlay data (with embedded-container sniffing)
- Imports/exports of note, signatures, manifests, .NET/CLR presence
- Compile timestamps (incl. reproducible-build detection)
- Custom regex rules from a JSON config

Severity scale: 🔴 Critical · 🟠 High · 🟡 Medium · 🔵 Low · ⚪ Info.
Findings are marked `confirmed` (parsed from a PE structure) or `heuristic`
(pattern match), with a confidence level.

## Installation

```bash
pip install .            # from the project root
# or for development:
pip install -e .[dev]
```

Requires Python ≥ 3.9 and [`pefile`](https://pypi.org/project/pefile/) (installed
automatically).

## Usage

```bash
pe-oopssec analyze sample.exe              # full OPSEC audit
pe-oopssec analyze sample.dll ./samples/*  # multiple inputs
pe-oopssec analyze ./malware/ -r           # recursive directory scan
pe-oopssec analyze sample.exe --json report.json --csv report.csv --html report.html
pe-oopssec analyze sample.exe --min-severity high
pe-oopssec analyze sample.exe --config myrules.json
pe-oopssec strings sample.exe --offsets    # strings with file offsets
pe-oopssec metadata sample.exe             # hashes, sections, timestamps, imphash
pe-oopssec --help
```

Global options: `-q/--quiet` (summary only), `-v/--verbose` (all findings +
info log), `--debug`, `--version`.

Exit codes: `0` = low/clean risk · `1` = medium or higher risk found · `2` = error.

## Sample output

```
PE-OopsSec
==========
File: sample.exe
Architecture: x64
Size: 1.50 KB
OPSEC Risk: CRITICAL (score 100/100)
Critical : 1
High     : 7
Medium   : 6
Low      : 5
Info     : 1

[CRITICAL] developer_project_path
Value: C:\Users\jdoe\Projects\secret-tool\build\tool.pdb
Location: String (ascii) / offset 0x400
Reason: Absolute Windows path revealing username 'jdoe' and project/build directory
structure. An attacker can profile the developer and target them socially or via
infrastructure.
Fix: Build with release paths (e.g. D:\a\ CI paths), use PDB source stripping
(/PDBALTPATH), and avoid embedding absolute paths in __FILE__-style macros.
```

See `examples/` for a full terminal, JSON, CSV, and HTML report produced from
`examples/sample.exe`.

## Custom rules

Copy `config.example.json`, adjust, and pass `--config`:

```json
{
  "exclude_rule_ids": ["temp_dirs"],
  "known_usernames": ["jdoe"],
  "extra_patterns": {
    "project_codename": [
      {"pattern": "secret-tool", "severity": "critical",
       "reason": "Project codename must not appear in shipped binaries.",
       "remediation": "Rename build outputs and strip embedded strings."}
    ]
  }
}
```

`known_usernames` upgrades any matching username to Critical.
`extra_patterns` adds arbitrary regex rules without touching the code.

## Adding a detection rule

Subclass `Rule` in `pe_oopssec/detectors/rules.py` (or a new module imported from
`analyzer.py`), decorate with `@register`, and return `Finding` objects:

```python
@register
class MyRule(Rule):
    RULE_ID = "my_rule"
    def run(self, d: PEData) -> List[Finding]:
        return [Finding(type="my_finding", severity=Severity.MEDIUM,
                        value="...", location="...", reason="...",
                        remediation="...")]
```

The registry picks it up automatically; no other code changes needed.

## Architecture

```
pe_oopssec/
├── cli.py          # argparse CLI: analyze / strings / metadata
├── analyzer.py     # orchestration: parse → run rules → build result
├── pe_parser.py    # robust pefile wrapper, hashing, string extraction
├── findings.py     # Finding / Severity / AnalysisResult model + scoring
├── report.py       # terminal, JSON, CSV, HTML renderers
├── config.py       # JSON config loading
└── detectors/
    ├── __init__.py # Rule base class + registry + shared regex patterns
    └── rules.py    # 20 built-in detection rules
```

Every rule runs inside a try/except; a failing rule or malformed structure is
recorded as an error and never crashes the run. Corrupt PEs, non-PE files,
oversized files, and packed binaries are all handled gracefully.

## Running tests

```bash
pip install -e .[dev]
pytest tests/ -v
```

The test suite builds a minimal synthetic x64 PE in memory (no Windows needed)
and verifies string extraction, individual rules, severity filtering, custom and
excluded rules, the analyzer end-to-end, all CLI subcommands, and corrupt-input
handling.

## Security notes

- Strictly read-only static analysis. The analyzed file is **never** executed.
- Large-file guard (default 512 MB, configurable).
- All findings default to conservative severity; heuristic matches are labeled
  as such so you can distinguish hard evidence from pattern noise.

## License

MIT
