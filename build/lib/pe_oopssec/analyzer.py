"""Analysis orchestration: parse -> run rules -> build result."""

from __future__ import annotations

import logging
import os
from typing import List, Optional

from .config import Config
from .findings import AnalysisResult, Severity
from .pe_parser import parse_file
from .detectors import run_all
from . import detectors  # noqa: F401  (registers built-in rules)
from .detectors import rules  # noqa: F401

log = logging.getLogger("pe-oopssec.analyzer")


def analyze_file(path: str, config: Optional[Config] = None,
                 min_severity: Optional[Severity] = None) -> AnalysisResult:
    config = config or Config()
    result = AnalysisResult(file_path=path, file_name=os.path.basename(path))
    try:
        d = parse_file(path, max_file_size=config.max_file_size_mb * 1024 * 1024,
                       min_strlen=config.min_string_length)
    except ValueError as e:
        result.errors.append(str(e))
        return result
    except OSError as e:
        result.errors.append(f"Cannot read file: {e}")
        return result

    result.file_size = d.size
    result.md5, result.sha1, result.sha256 = d.md5, d.sha1, d.sha256
    result.imphash = d.imphash
    result.errors.extend(d.errors)
    if not d.is_pe:
        return result

    result.architecture = d.architecture
    result.subsystem = d.subsystem
    result.compile_timestamp = d.compile_timestamp
    result.is_dll = d.is_dll
    result.is_dotnet = d.is_dotnet
    result.sections = [s["name"] for s in d.sections]
    result.signed = _signed(d)

    try:
        findings = run_all(d, config)
    except Exception as e:  # never crash the whole run
        log.exception("detection engine error")
        findings = []
        result.errors.append(f"detection engine error: {e}")

    if min_severity is not None:
        findings = [f for f in findings if f.severity.rank <= min_severity.rank]

    result.findings = findings
    return result


def _signed(d) -> Optional[bool]:
    try:
        import pefile
        sec = d.pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        return bool(sec.VirtualAddress and sec.Size)
    except Exception:
        return None


def analyze_paths(paths: List[str], recursive: bool = False,
                  config: Optional[Config] = None,
                  min_severity: Optional[Severity] = None) -> List[AnalysisResult]:
    """Expand files/dirs/globs into PE candidates and analyze each."""
    config = config or Config()
    import glob
    from pathlib import Path

    files: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            it = Path(p).rglob("*") if recursive else Path(p).glob("*")
            files.extend(str(f) for f in it if f.is_file())
        elif any(ch in p for ch in "*?["):
            files.extend(glob.glob(p, recursive=recursive))
        elif os.path.isfile(p):
            files.append(p)
        else:
            log.warning("Path not found: %s", p)

    results = []
    for f in files:
        log.debug("Analyzing %s", f)
        results.append(analyze_file(f, config, min_severity))
    return results
