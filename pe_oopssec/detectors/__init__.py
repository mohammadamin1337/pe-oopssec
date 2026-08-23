"""Detection rule registry. Add a new rule by subclassing Rule and defining
RULE_ID + run(); the registry picks it up automatically."""

from __future__ import annotations

import logging
import re
from typing import List, Iterable

from ..pe_parser import PEData
from ..findings import Finding, Severity
from ..config import Config

log = logging.getLogger("pe-oopssec.detectors")


class Rule:
    RULE_ID: str = "base"
    DESCRIPTION: str = ""

    def __init__(self, config: Config):
        self.config = config

    def run(self, d: PEData) -> List[Finding]:
        raise NotImplementedError

    # helper: dedupe findings by (type, value) keeping first
    @staticmethod
    def dedupe(findings: Iterable[Finding]) -> List[Finding]:
        seen = set()
        out = []
        for f in findings:
            key = (f.type, f.value)
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out

    def iter_strings(self, d: PEData, encodings=("ascii", "utf-16le")):
        for s in d.strings:
            if s.encoding in encodings:
                yield s


_REGISTRY: List[type] = []


def register(cls):
    _REGISTRY.append(cls)
    return cls


def all_rules() -> List[type]:
    return list(_REGISTRY)


def run_all(d: PEData, config: Config) -> List[Finding]:
    findings: List[Finding] = []
    for cls in all_rules():
        if cls.RULE_ID in config.exclude_rule_ids:
            continue
        try:
            results = cls(config).run(d)
            findings.extend(results)
        except Exception as e:
            log.debug("rule %s failed on %s: %s", cls.RULE_ID, d.path, e)
    return findings


# ---------------------------------------------------------------------------
# Shared compiled patterns

WIN_USER_PATH = re.compile(
    r"[A-Za-z]:\\+Users\\+([^\\/:*?\"<>|\s]{1,64})"
    r'((?:\\+[^<>:"|?*\r\n]{1,128})*)', re.IGNORECASE)
UNIX_HOME_PATH = re.compile(r"(?:/home|/Users)/([A-Za-z0-9._-]{1,32})((?:/[^\s\"']{0,128})?)")
PDB_PATH = re.compile(r"([A-Za-z]:\\[^\r\n\"']*?\.pdb|\\\\[^\r\n\"']*?\.pdb|[a-z]:/[^\r\n\"']*?\.pdb)",
                      re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)"
    r"+(?:com|net|org|io|dev|local|corp|internal|lan|de|uk|ru|cn|fr|nl|se|edu|gov|info|biz|xyz|me)\b")
URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>]{4,256}", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
ENV_VAR = re.compile(r"\b(?:USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOMEDRIVE|"
                     r"HOMEPATH|USERNAME|COMPUTERNAME|PATH|PATHEXT|ProgramFiles|"
                     r"VisualStudioDir|windir|SystemRoot)\b")
GIT_ARTIFACT = re.compile(
    r"(?:\.git[\\/](?:config|HEAD|index|refs)|\.svn[\\/]|\.gitignore|"
    r"git\+(?:ssh|https)?://|github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|"
    r"bitbucket\.org/|gitlab\.com/)", re.IGNORECASE)
IDE_ARTIFACT = re.compile(
    r"(?:\.vs[\\/]|\.vscode[\\/]|\.idea[\\/]|\.code-workspace|\.sln\b|\.suo\b|"
    r"\.vcxproj(?:\.filters)?\b|\.csproj\b|\.pdb\b.*Visual)", re.IGNORECASE)
TEMP_DIR = re.compile(
    r"(?:\\+Users\\+[^\\\s]+\\+AppData\\+Local\\+Temp\b|/tmp\b|\\+Temp\b|TempDir)", re.IGNORECASE)
SECRET_RE = re.compile(
    r"\b(?:api[_-]?key|apikey|secret|passwd|password|pwd|token|bearer|"
    r"private[_-]?key|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|"
    r"ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,})\b", re.IGNORECASE)
MACHINE_NAME = re.compile(r"\\{2}([A-Z0-9][A-Z0-9_-]{2,15})\\")  # UNC \\MACHINE\...
SRC_FILE = re.compile(
    r"\b[A-Za-z0-9_][A-Za-z0-9_.-]*"
    r"\.(?:c|cc|cpp|cxx|h|hpp|cs|py|rs|go|java|asm|s|rc|resx|xaml|vb|fs)\b")
TEMPORAL_STR = re.compile(
    r"\b(?:C:\\(?:Program Files|Windows)|/usr/(?:lib|include|share|src)|/opt/)", re.IGNORECASE)


def loc_str(section=None, offset=None):
    parts = []
    if section:
        parts.append(section)
    if offset is not None:
        parts.append(f"offset 0x{offset:x}")
    return ", ".join(parts) or "Unknown"
