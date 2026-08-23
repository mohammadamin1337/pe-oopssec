"""Robust, read-only PE parsing wrapper around pefile.

Never executes the target file. All parsing failures are captured as
ParseError entries instead of crashing.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

import pefile

log = logging.getLogger("pe-oopssec.parser")

MACHINE_NAMES = {
    0x014c: "x86", 0x8664: "x64", 0x01c0: "ARM", 0xaa64: "ARM64",
    0x01c4: "ARMNT", 0x0200: "IA64", 0x5032: "RISC-V 32", 0x5064: "RISC-V 64",
}

SUBSYSTEM_NAMES = {
    1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 5: "OS2_CUI",
    7: "POSIX_CUI", 9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION",
    11: "EFI_BOOT_DRIVER", 12: "EFI_RUNTIME_DRIVER", 14: "XBOX",
}


@dataclass
class StringHit:
    value: str
    encoding: str          # ascii | utf-16le
    offset: int            # raw file offset
    section: Optional[str] = None
    rva: Optional[int] = None


@dataclass
class PEData:
    """Everything the detection engines may need about one PE file."""
    path: str
    data: bytes
    pe: Optional[pefile.PE] = None
    errors: List[str] = field(default_factory=list)
    is_pe: bool = True

    # Basic info (filled by PEParseError wrapper on total failure)
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    architecture: str = "unknown"
    subsystem: str = ""
    compile_timestamp: Optional[str] = None
    is_dll: bool = False
    is_dotnet: bool = False
    sections: List[Dict[str, Any]] = field(default_factory=list)
    section_names: List[str] = field(default_factory=list)
    imphash: str = ""
    strings: List[StringHit] = field(default_factory=list)
    overlay: Optional[Dict[str, Any]] = None

    def section_for_offset(self, offset: int) -> Optional[str]:
        for s in self.sections:
            if s["pointer_raw_data"] <= offset < s["pointer_raw_data"] + max(s["raw_size"], 1):
                return s["name"]
        return None

    def off_to_rva(self, offset: int) -> Optional[int]:
        if self.pe is None:
            return None
        try:
            return self.pe.get_rva_from_offset(offset)
        except Exception:
            return None


def _safe(fn, errors, what, default=None):
    try:
        return fn()
    except Exception as e:
        errors.append(f"{what}: {e}")
        return default


def compute_hashes(data: bytes):
    return (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(),
            hashlib.sha256(data).hexdigest())


def _utc_timestamp(ts: int) -> Optional[str]:
    try:
        if ts == 0:
            return None
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        if dt.year < 1990 or dt.year > 2100:
            return f"implausible (raw=0x{ts:x})"
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        return f"invalid (raw=0x{ts:x})"


def parse_file(path: str, max_file_size: int = 512 * 1024 * 1024,
               extract_strings_flag: bool = True, min_strlen: int = 5) -> PEData:
    """Parse a PE file safely. Returns PEData even for non-PE/corrupt files."""
    errors: List[str] = []
    size = os.path.getsize(path)
    if size > max_file_size:
        raise ValueError(f"File too large ({size} bytes > limit {max_file_size})")

    with open(path, "rb") as f:
        data = f.read()

    d = PEData(path=path, data=data, errors=errors, size=size)
    d.md5, d.sha1, d.sha256 = compute_hashes(data)

    if data[:2] != b"MZ":
        d.is_pe = False
        errors.append("Not a PE file (missing MZ signature)")
        return d

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        d.is_pe = False
        errors.append(f"Unparseable PE: {e}")
        return d
    except Exception as e:  # extremely malformed inputs
        d.is_pe = False
        errors.append(f"Unparseable PE: {e}")
        return d

    d.pe = pe

    d.architecture = MACHINE_NAMES.get(pe.FILE_HEADER.Machine,
                                       f"unknown(0x{pe.FILE_HEADER.Machine:x})")
    d.subsystem = SUBSYSTEM_NAMES.get(pe.OPTIONAL_HEADER.Subsystem,
                                      f"unknown({pe.OPTIONAL_HEADER.Subsystem})")
    d.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)  # IMAGE_FILE_DLL
    d.compile_timestamp = _utc_timestamp(pe.FILE_HEADER.TimeDateStamp)

    # Sections (raw copy so detectors never see pefile lazily-parse surprises)
    for s in pe.sections:
        try:
            name = s.Name.rstrip(b"\x00").decode("utf-8", "replace")
        except Exception:
            name = "<invalid>"
        d.sections.append({
            "name": name,
            "vsize": s.Misc_VirtualSize,
            "virtual_address": s.VirtualAddress,
            "raw_size": s.SizeOfRawData,
            "pointer_raw_data": s.PointerToRawData,
            "characteristics": s.Characteristics,
            "entropy": _safe(lambda: s.get_entropy(), errors, f"entropy({name})", 0.0),
        })
    d.section_names = [s["name"] for s in d.sections]

    d.imphash = _safe(lambda: pe.get_imphash() or "", errors, "imphash", "") or ""

    # .NET check
    try:
        d.is_dotnet = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]].VirtualAddress)
    except Exception:
        d.is_dotnet = False

    # Overlay
    try:
        ov = pe.get_overlay_data_start_offset()
        if ov is not None and size > ov:
            d.overlay = {"offset": ov, "size": size - ov,
                         "head": data[ov:ov + 64]}
    except Exception:
        pass

    if extract_strings_flag:
        d.strings = extract_strings(data, min_strlen=min_strlen)
        for hit in d.strings:
            hit.section = d.section_for_offset(hit.offset)
            hit.rva = d.off_to_rva(hit.offset)

    return d


_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % 5)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % 5)


def extract_strings(data: bytes, min_strlen: int = 5, max_strlen: int = 4096,
                    max_hits: int = 2_000_000) -> List[StringHit]:
    """Extract ASCII and UTF-16LE printable strings with file offsets."""
    hits: List[StringHit] = []
    for m in _ASCII_RE.finditer(data):
        if m.end() - m.start() >= min_strlen:
            hits.append(StringHit(m.group()[:max_strlen].decode("ascii", "replace"),
                                  "ascii", m.start()))
            if len(hits) >= max_hits:
                return hits
    for m in _UTF16_RE.finditer(data):
        if (m.end() - m.start()) // 2 >= min_strlen:
            hits.append(StringHit(
                m.group()[:max_strlen * 2].decode("utf-16-le", "replace"),
                "utf-16le", m.start()))
            if len(hits) >= max_hits:
                break
    return hits


def rich_header_info(pe) -> Optional[Dict[str, Any]]:
    """Parse the Rich header (compiler/toolchain product IDs)."""
    try:
        rh = getattr(pe, "RICH_HEADER", None) or getattr(
            pe, "rich_header", None)
        if not rh or not rh.get("values"):
            return None
        vals = rh["values"]
        prod_ids = []
        for i in range(0, len(vals) - 1, 2):
            prod_id, build = vals[i] & 0xFFFF, (vals[i] >> 16) & 0xFFFF
            count = vals[i + 1]
            prod_ids.append({"product_id": prod_id, "build": build,
                             "count": count})
        return {"clear_key": rh.get("clearkey"),
                "checksum": rh.get("checksum"),
                "products": prod_ids}
    except Exception:
        return None


def debug_directory_entries(pe) -> List[Dict[str, Any]]:
    out = []
    try:
        for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            st = dbg.struct
            out.append({
                "type": pefile.DEBUG_TYPE.get(st.Type, str(st.Type)),
                "raw_pointer": getattr(st, "PointerToRawData", 0),
                "rva": st.AddressOfRawData,
                "size": st.SizeOfData,
            })
    except Exception:
        pass
    return out


def version_info(pe) -> Dict[str, str]:
    out = {}
    try:
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi.get("FileInfo", []):
                if entry.get("Type") == "StringTable" or "StringTable" in entry:
                    table = entry.get("StringTable", entry)
                    if isinstance(table, dict):
                        for k, v in table.items():
                            if k not in ("Type", "Length", "ValueLength"):
                                out[str(k)] = str(v)
    except Exception:
        pass
    return out
