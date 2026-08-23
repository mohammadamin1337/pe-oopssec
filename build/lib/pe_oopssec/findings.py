"""Finding model and severity definitions."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional, Dict, Any


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def label(self) -> str:
        return {
            Severity.CRITICAL: "🔴 Critical",
            Severity.HIGH: "🟠 High",
            Severity.MEDIUM: "🟡 Medium",
            Severity.LOW: "🔵 Low",
            Severity.INFO: "⚪ Info",
        }[self]

    @property
    def rank(self) -> int:
        return {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
                Severity.LOW: 3, Severity.INFO: 4}[self]

    @classmethod
    def from_string(cls, s: str) -> "Severity":
        try:
            return cls(s.strip().lower())
        except ValueError:
            raise ValueError(f"Unknown severity: {s!r} (use critical|high|medium|low|info)")


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                  Severity.LOW, Severity.INFO]


@dataclass
class Finding:
    type: str                      # e.g. "windows_user_path"
    severity: Severity
    value: str                     # exact matched value
    reason: str                    # why this is an OPSEC concern
    remediation: str               # recommended fix
    location: str = "Unknown"      # logical location, e.g. "Debug Directory", ".rdata"
    section: Optional[str] = None  # PE section name
    offset: Optional[int] = None   # raw file offset
    rva: Optional[int] = None      # relative virtual address
    confidence: str = "medium"     # confirmed | high | medium | low
    source: str = "heuristic"      # confirmed | heuristic
    tags: list = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class AnalysisResult:
    file_path: str
    file_name: str
    file_size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    architecture: str = "unknown"
    subsystem: str = ""
    compile_timestamp: Optional[str] = None
    is_dll: bool = False
    is_dotnet: bool = False
    signed: Optional[bool] = None
    sections: list = field(default_factory=list)
    imphash: str = ""
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        weights = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4,
                   Severity.LOW: 1, Severity.INFO: 0}
        return min(100, sum(weights[f.severity] for f in self.findings))

    @property
    def risk_level(self) -> str:
        s = self.risk_score
        if s >= 60:
            return "CRITICAL"
        if s >= 30:
            return "HIGH"
        if s >= 10:
            return "MEDIUM"
        if s > 0:
            return "LOW"
        return "CLEAN"

    def counts(self) -> Dict[Severity, int]:
        return {sev: sum(1 for f in self.findings if f.severity == sev)
                for sev in SEVERITY_ORDER}

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: f.severity.rank)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file_path,
            "file_name": self.file_name,
            "size": self.file_size,
            "hashes": {"md5": self.md5, "sha1": self.sha1, "sha256": self.sha256,
                       "imphash": self.imphash},
            "architecture": self.architecture,
            "subsystem": self.subsystem,
            "compile_timestamp": self.compile_timestamp,
            "is_dll": self.is_dll,
            "is_dotnet": self.is_dotnet,
            "signed": self.signed,
            "sections": self.sections,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "counts": {k.value: v for k, v in self.counts().items()},
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
        }
