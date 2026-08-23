"""All built-in OPSEC detection rules. Importing this module registers them."""

from __future__ import annotations

import re
from typing import List

import pefile

from . import (Rule, register, WIN_USER_PATH, UNIX_HOME_PATH, PDB_PATH, DOMAIN_RE,
               URL_RE, EMAIL_RE, IP_RE, ENV_VAR, GIT_ARTIFACT, IDE_ARTIFACT,
               TEMP_DIR, SECRET_RE, MACHINE_NAME, SRC_FILE)
from ..findings import Finding, Severity
from ..pe_parser import PEData, rich_header_info, debug_directory_entries, version_info

RICH_PRODUCTS = {
    0x0104: "MASM 6.x", 0x0105: "MASM 7.x", 0x0160: "Visual Basic 5",
    0x016f: "VB 6", 0x0101: "VC 4", 0x4210: "VC++ 2010 x86", 0x4211: "VC++ 2010 x64",
    0x4710: "VC++ 2012", 0x4711: "VC++ 2012 x64", 0x5210: "VC++ 2013",
    0x5310: "VC++ 2015", 0x5901: "VC++ 2017", 0x61c0: "VS 2019 toolset",
    0x6a1a: "VS 2019 16.x", 0x7a00: "VS 2022 toolset", 0x7580: "VS 2022 17.x",
    0x9799: "VC++ 2008", 0x1ba9: "VS 2008",
}
COMMON_DIRS = {
    "desktop", "documents", "downloads", "projects", "source", "repos",
    "work", "dev", "code", "build", "bin", "obj", "src", "visual studio",
    "visualstudio", "workspace", "github", "development", "studio",
}


@register
class WindowsUserPathRule(Rule):
    RULE_ID = "windows_user_path"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in WIN_USER_PATH.finditer(s.value):
                user, rest = m.group(1), m.group(2) or ""
                rest_l = rest.lower().strip("\\")
                is_profile_shell = user.lower() in ("public", "default", "all users", "administrator") \
                    and not rest_l
                if is_profile_shell:
                    continue  # boilerplate, not a real disclosure
                is_generic = user.lower() in ("public", "default", "all users",
                                              "windows", "programdata")
                dev_dir = any(part in COMMON_DIRS for part in rest_l.split("\\"))
                username_known = user.lower() in [u.lower() for u in self.config.known_usernames]
                if username_known or (not is_generic and (rest_l or dev_dir)):
                    sev = Severity.HIGH
                    if dev_dir or username_known:
                        sev = Severity.CRITICAL
                    out.append(Finding(
                        type="windows_user_path" if not dev_dir else "developer_project_path",
                        severity=sev,
                        value=m.group(0),
                        location=f"String ({s.encoding})",
                        section=s.section, offset=s.offset, rva=s.rva,
                        source="confirmed",
                        reason=(f"Absolute Windows path revealing username '{user}'"
                                + (" and project/build directory structure" if dev_dir else "")
                                + ". An attacker can profile the developer and target them "
                                  "socially or via infrastructure."),
                        remediation="Build with release paths (e.g. D:\\a\\ CI paths), use "
                                    "PDB source stripping (/PDBALTPATH), and avoid embedding "
                                    "absolute paths in __FILE__-style macros.",
                        tags=["path", "username"] + (["project"] if dev_dir else []),
                    ))
        return self.dedupe(out)


@register
class UnixPathRule(Rule):
    RULE_ID = "unix_path"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in UNIX_HOME_PATH.finditer(s.value):
                user = m.group(1)
                if user in (".", "..", "share"):
                    continue
                dev_dir = any(p in COMMON_DIRS for p in (m.group(2) or "").lower().split("/"))
                out.append(Finding(
                    type="unix_home_path",
                    severity=Severity.HIGH if dev_dir else Severity.MEDIUM,
                    value=m.group(0),
                    location=f"String ({s.encoding})",
                    section=s.section, offset=s.offset, rva=s.rva,
                    source="confirmed",
                    reason="Unix home path suggests cross-platform development and reveals "
                           "the developer's local username" + (" and project layout" if dev_dir else "") + ".",
                    remediation="Avoid baking POSIX build paths into Windows artifacts; strip "
                                "assert/panic paths from release builds.",
                    tags=["path", "username", "cross-platform"],
                ))
        return self.dedupe(out)


@register
class PdbPathRule(Rule):
    RULE_ID = "pdb_path"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        # Debug directory (authoritative)
        if d.pe is not None:
            for dbg in getattr(d.pe, "DIRECTORY_ENTRY_DEBUG", []):
                pdb_name = getattr(dbg, "PdbFileName", None)
                if pdb_name:
                    pdb = pdb_name.rstrip("\x00")
                    rva = getattr(dbg.entry.struct, "AddressOfRawData", None) if hasattr(dbg, "entry") else None
                    user = WIN_USER_PATH.search(pdb)
                    unix = UNIX_HOME_PATH.search(pdb)
                    sev = Severity.HIGH
                    if user or unix:
                        sev = Severity.CRITICAL
                    out.append(Finding(
                        type="pdb_path",
                        severity=sev,
                        value=pdb,
                        location="Debug Directory (CodeView)",
                        offset=dbg.struct.AddressOfRawData if hasattr(dbg, "struct") else None,
                        source="confirmed",
                        reason="PDB path from the debug directory fully reveals build machine "
                               "paths and project structure"
                               + (f" including username '{(user or unix).group(1)}'" if (user or unix) else "") + ".",
                        remediation="Link with /PDBALTPATH and /DEBUG:NONE for release, or strip "
                                    "the debug directory post-build.",
                        tags=["pdb", "debug"],
                    ))
        # Anywhere else in strings
        for s in self.iter_strings(d):
            for m in PDB_PATH.finditer(s.value):
                if WIN_USER_PATH.search(m.group(0)) or UNIX_HOME_PATH.search(m.group(0)):
                    out.append(Finding(
                        type="pdb_path_string",
                        severity=Severity.HIGH,
                        value=m.group(0),
                        location=f"String ({s.encoding})",
                        section=s.section, offset=s.offset, rva=s.rva,
                        reason="PDB reference outside the debug directory reveals build paths.",
                        remediation="Strip debug paths from release binaries.",
                        tags=["pdb"],
                    ))
        return self.dedupe(out)


@register
class MachineNameRule(Rule):
    RULE_ID = "machine_name"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in MACHINE_NAME.finditer(s.value):
                host = m.group(1)
                if host.lower() in ("localhost", "127.0.0.1", "server", "share", "domain", "workgroup"):
                    continue
                out.append(Finding(
                    type="machine_name_unc",
                    severity=Severity.HIGH,
                    value=m.group(0),
                    location=f"String ({s.encoding})",
                    section=s.section, offset=s.offset, rva=s.rva,
                    source="confirmed",
                    reason=f"UNC path reveals build/storage machine name '{host}'.",
                    remediation="Remove UNC paths from build scripts and embedded configuration.",
                    tags=["hostname"],
                ))
        # COMPUTERNAME env values like DESKTOP-XXXXX
        for s in self.iter_strings(d):
            if re.search(r"\b(?:DESKTOP|LAPTOP|PC|WIN)-[A-Z0-9]{6,10}\b", s.value):
                out.append(Finding(
                    type="machine_name_pattern",
                    severity=Severity.MEDIUM,
                    value=s.value[:120],
                    location=f"String ({s.encoding})",
                    section=s.section, offset=s.offset, rva=s.rva,
                    reason="Windows default machine-name pattern (DESKTOP-XXXXXXX) present.",
                    remediation="Avoid logging or embedding environment variables in release builds.",
                    tags=["hostname"],
                ))
        return self.dedupe(out)


@register
class SourceFileRule(Rule):
    RULE_ID = "source_files"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in SRC_FILE.finditer(s.value):
                path = m.group(0)
                # only interesting when it looks like part of a path with dirs
                if not re.search(r"[\\/]", s.value[max(0, m.start()-80):m.end()+5]):
                    continue
                out.append(Finding(
                    type="source_file_reference",
                    severity=Severity.MEDIUM,
                    value=path,
                    location=f"String ({s.encoding})",
                    section=s.section, offset=s.offset, rva=s.rva,
                    reason="Reference to a source-code file reveals project filenames and, "
                           "combined with surrounding paths, directory structure.",
                    remediation="Strip assertions/panic messages, or use release builds that "
                                "remove file/line macros.",
                    tags=["source", "project"],
                ))
        return self.dedupe(out)


@register
class NetworkIndicatorRule(Rule):
    RULE_ID = "network_indicators"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        internal_dom = re.compile(r"\.(?:local|corp|internal|lan)\b", re.IGNORECASE)
        for s in self.iter_strings(d):
            for m in URL_RE.finditer(s.value):
                out.append(Finding(
                    type="url", severity=Severity.MEDIUM, value=m.group(0),
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="Embedded URL may expose infrastructure (C2-like or internal "
                           "endpoints) and is used for IOC fingerprinting.",
                    remediation="Remove hardcoded URLs; load endpoints from configuration.",
                    tags=["url", "ioc"]))
            for m in EMAIL_RE.finditer(s.value):
                out.append(Finding(
                    type="email_address", severity=Severity.HIGH, value=m.group(0),
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="Email address likely identifies a developer or organization.",
                    remediation="Remove authorship emails from manifests and version resources.",
                    tags=["email", "identity"]))
            for m in IP_RE.finditer(s.value):
                if m.group(0).startswith(("0.", "255.")):
                    continue
                out.append(Finding(
                    type="ip_address", severity=Severity.MEDIUM, value=m.group(0),
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="Hardcoded IP address may expose internal or attacker-attributable "
                           "infrastructure.",
                    remediation="Remove hardcoded IPs from release binaries.",
                    tags=["network", "ioc"]))
            for m in DOMAIN_RE.finditer(s.value):
                val = m.group(0)
                if internal_dom.search(val):
                    sev, why = Severity.HIGH, "Internal/corporate domain exposes the organization's network naming."
                elif val.lower().endswith((".local",)):
                    sev, why = Severity.HIGH, "mDNS/local domain reveals LAN naming."
                else:
                    sev, why = Severity.LOW, "Public domain reference useful for fingerprinting."
                out.append(Finding(
                    type="domain", severity=sev, value=val,
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva, confidence="medium",
                    reason=why,
                    remediation="Avoid embedding internal domains; keep external references minimal.",
                    tags=["domain", "ioc"]))
        return self.dedupe(out)


@register
class EnvVarRule(Rule):
    RULE_ID = "env_vars"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        interesting = {"USERNAME", "COMPUTERNAME", "USERPROFILE", "APPDATA",
                       "LOCALAPPDATA"}
        for s in self.iter_strings(d):
            for m in ENV_VAR.finditer(s.value):
                if m.group(0) in interesting:
                    out.append(Finding(
                        type="env_var_reference", severity=Severity.LOW,
                        value=m.group(0),
                        location=f"String ({s.encoding})", section=s.section,
                        offset=s.offset, rva=s.rva,
                        reason="Reference to an identity-bearing environment variable; the "
                               "value itself is not embedded, but expansion at runtime or in "
                               "logs may leak it.",
                        remediation="Ensure environment variables are not logged or embedded in diagnostics.",
                        tags=["environment"]))
        return self.dedupe(out)


@register
class GitArtifactRule(Rule):
    RULE_ID = "git_artifacts"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in GIT_ARTIFACT.finditer(s.value):
                out.append(Finding(
                    type="source_control_artifact",
                    severity=Severity.HIGH if "github.com/" in m.group(0).lower() else Severity.MEDIUM,
                    value=m.group(0),
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="Source-control artifact reveals repository host, owner or layout — "
                           "may identify the developer or private repos.",
                    remediation="Exclude .git metadata and repo URLs from build inputs and resources.",
                    tags=["git", "source-control"]))
        return self.dedupe(out)


@register
class IdeArtifactRule(Rule):
    RULE_ID = "ide_artifacts"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in IDE_ARTIFACT.finditer(s.value):
                out.append(Finding(
                    type="ide_artifact", severity=Severity.LOW,
                    value=m.group(0),
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="IDE project artifact indicates the toolchain/workspace layout "
                           "used to build this binary.",
                    remediation="Avoid embedding solution/project paths in build products.",
                    tags=["ide"]))
        return self.dedupe(out)


@register
class TempDirRule(Rule):
    RULE_ID = "temp_dirs"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            for m in TEMP_DIR.finditer(s.value):
                out.append(Finding(
                    type="temp_directory", severity=Severity.LOW,
                    value=m.group(0)[:160],
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="Temporary/build directory reference may reveal the build workflow "
                           "and local username (AppData\\...\\Temp).",
                    remediation="Build in neutral directories; clean intermediate paths from artifacts.",
                    tags=["build"]))
        return self.dedupe(out)


@register
class SecretRule(Rule):
    RULE_ID = "potential_secrets"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        strong = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|"
                            r"xox[baprs]-[A-Za-z0-9-]{10,}|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY)\b")
        for s in self.iter_strings(d):
            for m in SECRET_RE.finditer(s.value):
                sev = Severity.CRITICAL if strong.search(m.group(0)) else Severity.HIGH
                out.append(Finding(
                    type="potential_secret", severity=sev,
                    value=m.group(0)[:64],
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    confidence="low" if not strong.search(m.group(0)) else "high",
                    reason="Credential-like keyword; if an actual key/token value follows, "
                           "this is direct secret disclosure.",
                    remediation="Never embed credentials; rotate any key that may have shipped.",
                    tags=["secret", "credential"]))
        return self.dedupe(out)


@register
class VersionInfoRule(Rule):
    RULE_ID = "version_info"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.pe is None:
            return out
        vi = version_info(d.pe)
        if not vi:
            return out
        identity_keys = ("CompanyName", "LegalCopyright", "Comments", "Owner",
                         "Author", "LegalTrademarks")
        for k, v in vi.items():
            if not v:
                continue
            if k in identity_keys:
                sev = Severity.LOW
                if k == "CompanyName" or (k == "Comments" and re.search(r"[A-Za-z]:\\|/home/", v)):
                    sev = Severity.MEDIUM
                out.append(Finding(
                    type="version_info_field", severity=sev,
                    value=f"{k}={v}", location="Version Resource",
                    source="confirmed",
                    reason="Version-resource metadata attributes the binary to an organization "
                           "or author.",
                    remediation="Populate version info with neutral values (or strip it) for "
                                "sensitive builds.",
                    tags=["metadata"]))
            elif k in ("InternalName", "OriginalFilename", "ProductName", "FileDescription"):
                out.append(Finding(
                    type="version_info_field", severity=Severity.INFO,
                    value=f"{k}={v}", location="Version Resource",
                    source="confirmed",
                    reason="Standard version metadata; useful for fingerprinting.",
                    remediation="None required unless names are sensitive.",
                    tags=["metadata"]))
        return self.dedupe(out)


@register
class RichHeaderRule(Rule):
    RULE_ID = "rich_header"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.pe is None:
            return out
        rh = rich_header_info(d.pe)
        if not rh or not rh["products"]:
            return out
        tools = []
        for p in rh["products"]:
            name = RICH_PRODUCTS.get(p["product_id"])
            if name:
                tools.append(f"{name} (build {p['build']}, used {p['count']}x)")
        if tools:
            out.append(Finding(
                type="rich_header_toolchain", severity=Severity.MEDIUM,
                value="; ".join(tools[:8]) + (" ..." if len(tools) > 8 else ""),
                location="Rich Header", source="confirmed",
                reason="Rich header records the exact compiler/linker toolset used, enabling "
                       "toolchain fingerprinting and build-attribution.",
                remediation="Strip the Rich header for release builds (e.g. with a "
                            "post-build sanitizer).",
                tags=["compiler", "fingerprint"],
                details={"products": rh["products"]}))
        return out


@register
class DebugDirectoryRule(Rule):
    RULE_ID = "debug_directory"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.pe is None:
            return out
        entries = debug_directory_entries(d.pe)
        types = {e["type"] for e in entries}
        if not types:
            return out
        out.append(Finding(
            type="debug_directory_present", severity=Severity.MEDIUM,
            value=", ".join(sorted(types)), location="Debug Directory",
            source="confirmed",
            reason="Debug directory entries (e.g. CodeView, VC Feature, POGO) are build-"
                   "process artifacts; CodeView entries embed a PDB path.",
            remediation="Build release binaries with /DEBUG:NONE or strip the debug directory.",
            tags=["debug"]))
        return out


@register
class SectionsRule(Rule):
    RULE_ID = "sections"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        suspicious = {".vmp0", ".vmp1", ".themida", ".aspack", ".upx", ".UPX0",
                      ".UPX1", ".petite", ".nsp1", ".nsp2", ".ennea", ".svkp"}
        for s in d.sections:
            name = s["name"].lower()
            if name in suspicious or (s["entropy"] or 0) > 7.2 and s["raw_size"] > 4096:
                out.append(Finding(
                    type="packed_or_protected_section",
                    severity=Severity.LOW if name in suspicious else Severity.MEDIUM,
                    value=f"{s['name']} (entropy {s['entropy']:.2f})",
                    location="Section Table", section=s["name"],
                    source="confirmed" if name in suspicious else "heuristic",
                    confidence="medium",
                    reason="Section name/entropy indicates packing or protection, which "
                           "affects analysis and is itself a fingerprint.",
                    remediation="None (informational); be aware packers change static-analysis results.",
                    tags=["sections", "packing"]))
            out.append(Finding(
                type="section_info", severity=Severity.INFO,
                value=f"{s['name']}: vaddr=0x{s['virtual_address']:x} "
                      f"vsize=0x{s['vsize']:x} raw=0x{s['raw_size']:x} "
                      f"entropy={s['entropy']:.2f}",
                location="Section Table", section=s["name"],
                reason="PE section layout (informational).",
                remediation="None.",
                tags=["sections"]))
        return out


@register
class ImportsExportsRule(Rule):
    RULE_ID = "imports_exports"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.pe is None:
            return out
        watch = re.compile(r"(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|"
                           r"VirtualAlloc|WriteProcessMemory|CreateRemoteThread|"
                           r"SetWindowsHookEx|GetAsyncKeyState|CryptGenKey|"
                           r"InternetOpen|URLDownloadToFile|WinExec|ShellExecute)",
                           re.IGNORECASE)
        try:
            hits = set()
            for entry in getattr(d.pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode("utf-8", "replace")
                for imp in entry.imports:
                    if imp.name:
                        n = imp.name.decode("utf-8", "replace")
                        if watch.search(n):
                            hits.add(f"{dll}!{n}")
            for h in sorted(hits)[:40]:
                out.append(Finding(
                    type="notable_import", severity=Severity.INFO, value=h,
                    location="Import Table",
                    reason="API commonly associated with injection, debugging, keylogging or "
                           "download capability (informational).",
                    remediation="None.", tags=["imports"]))
        except Exception:
            pass
        try:
            exps = getattr(d.pe, "DIRECTORY_ENTRY_EXPORT", None)
            if exps and exps.symbols:
                names = [e.name.decode("utf-8", "replace")
                         for e in exps.symbols if e.name][:25]
                out.append(Finding(
                    type="export_table", severity=Severity.INFO,
                    value=", ".join(names), location="Export Table",
                    reason=f"Exports {len(exps.symbols)} symbols (informational).",
                    remediation="None.", tags=["exports"]))
        except Exception:
            pass
        return out


@register
class TimestampRule(Rule):
    RULE_ID = "timestamps"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.compile_timestamp:
            reproducible = getattr(d.pe.OPTIONAL_HEADER, "TimeDateStamp", 0) if d.pe else 0
            suspicious = "implausible" in d.compile_timestamp or "invalid" in d.compile_timestamp
            out.append(Finding(
                type="compile_timestamp", severity=Severity.LOW,
                value=d.compile_timestamp,
                location="COFF Header (TimeDateStamp)",
                source="confirmed",
                reason="Build timestamp can correlate the binary to a specific build event; "
                       "a bogus/zero value indicates reproducible builds (good OPSEC).",
                remediation="Use /Brepro or SOURCE_DATE_EPOCH for deterministic timestamps.",
                tags=["timestamp"]))
        return out


@register
class SignatureRule(Rule):
    RULE_ID = "signature"

    def run(self, d: PEData) -> List[Finding]:
        if d.pe is None:
            return []
        try:
            sec = d.pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            if sec.VirtualAddress and sec.Size:
                signer = "present"
                # rough check for Authenticode structures
                blob = d.data[sec.VirtualAddress:sec.VirtualAddress + sec.Size]
                if b"Microsoft" in blob or b"VeriSign" in blob or b"DigiCert" in blob:
                    signer += " (CA names visible in certificate blob)"
                return [Finding(
                    type="digital_signature", severity=Severity.INFO, value=signer,
                    location="Security Directory (WIN_CERTIFICATE)",
                    offset=sec.VirtualAddress, source="confirmed",
                    reason="Authenticode signature present; certificate subject identifies the "
                           "signing organization.",
                    remediation="None; note the certificate reveals the signer identity.",
                    tags=["signature"])]
        except Exception:
            pass
        return []


@register
class OverlayRule(Rule):
    RULE_ID = "overlay"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.overlay:
            head = d.overlay["head"]
            sig = ""
            if head[:2] == b"PK":
                sig = "ZIP/JAR container detected"
            elif head[:4] == b"\x89PNG":
                sig = "PNG image detected"
            m = re.search(rb"[\x20-\x7e]{8,}", head)
            printable = m.group().decode("ascii", "replace") if m else ""
            sev = Severity.MEDIUM if sig else Severity.LOW
            out.append(Finding(
                type="overlay_data", severity=sev,
                value=f"{d.overlay['size']} bytes" + (f" — {sig}" if sig else
                      (f" — starts with: {printable[:60]}" if printable else "")),
                location="Overlay", offset=d.overlay["offset"],
                confidence="medium",
                reason="Data appended after the last section is invisible to normal PE "
                       "tooling; it may hide payloads, installers or extra files.",
                remediation="Inspect the overlay manually; strip it if unintended.",
                tags=["overlay"]))
        return out


@register
class ResourceRule(Rule):
    RULE_ID = "resources"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.pe is None:
            return out
        try:
            for rt in getattr(d.pe, "DIRECTORY_ENTRY_RESOURCE", []):
                try:
                    rname = pefile.RESOURCE_TYPE.get(rt.struct.Id, str(rt.struct.Id))
                except Exception:
                    rname = getattr(rt.name, "name", "?")
                count = 0
                for e1 in rt.directory.entries:
                    for e2 in (getattr(e1.directory, "entries", []) or []):
                        count += 1
                out.append(Finding(
                    type="resource_type", severity=Severity.INFO,
                    value=f"{rname}: {count} entries", location="Resource Directory",
                    reason="Resource inventory (informational).",
                    remediation="None.", tags=["resources"]))
        except Exception:
            pass
        return out


@register
class DotNetRule(Rule):
    RULE_ID = "dotnet"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        if d.is_dotnet and d.pe is not None:
            try:
                for dt in getattr(d.pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR", []):
                    pass
                # simple: report presence
                out.append(Finding(
                    type="clr_metadata", severity=Severity.INFO,
                    value="Managed (.NET) binary", location="CLR Runtime Header",
                    reason=".NET metadata (types, strings, #US heap) is especially rich in "
                           "source-level artifacts and is trivially decompilable.",
                    remediation="Consider obfuscation awareness; review embedded strings carefully.",
                    tags=["dotnet"]))
            except Exception:
                pass
        return out


@register
class ManifestRule(Rule):
    RULE_ID = "manifest"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for s in self.iter_strings(d):
            if "<assembly" in s.value and "manifestVersion" in s.value:
                desc = re.search(r'<description>(.*?)</description>', s.value, re.S)
                val = desc.group(1)[:80] if desc else "embedded application manifest"
                out.append(Finding(
                    type="manifest", severity=Severity.LOW if desc else Severity.INFO,
                    value=val, location="Resource (RT_MANIFEST)",
                    section=s.section, offset=s.offset,
                    reason="Manifest description may name the product/organization.",
                    remediation="Keep manifest descriptions neutral.",
                    tags=["manifest"]))
                break
        return out


@register
class DebugStringsRule(Rule):
    RULE_ID = "debug_strings"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        pat = re.compile(r"\b(?:assert(?:ion)?\b|panic:|fatal:|traceback|stack trace|"
                         r"exception occurred|unhandled|debugger|debug print|"
                         r"TRACE\(|assert_failed)", re.IGNORECASE)
        for s in self.iter_strings(d):
            m = pat.search(s.value)
            if m:
                out.append(Finding(
                    type="diagnostic_string", severity=Severity.LOW,
                    value=s.value[:160],
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    confidence="medium",
                    reason="Assert/panic/traceback text indicates debug diagnostics compiled "
                           "into the binary and often carries source paths.",
                    remediation="Compile release with NDEBUG / panic=abort and strip assertions.",
                    tags=["debug", "diagnostics"]))
                if len(out) > 30:
                    break
        return self.dedupe(out)


@register
class ToolchainPathRule(Rule):
    RULE_ID = "toolchain_paths"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        pat = re.compile(r"(?:Program Files(?: \(x86\))?\\+[^\s\"]*?(?:Microsoft|Windows Kits|"
                         r"Visual Studio|LLVM|mingw|msys|dotnet|WindowsAPPSD)[^\s\"]*"
                         r"|/usr/(?:lib|include|share|src)/[^\s\"]*"
                                 r"|/opt/[A-Za-z0-9_.-]+(?:/[^\s\"]*)?)", re.IGNORECASE)
        for s in self.iter_strings(d):
            for m in pat.finditer(s.value):
                out.append(Finding(
                    type="toolchain_path", severity=Severity.MEDIUM,
                    value=m.group(0)[:200],
                    location=f"String ({s.encoding})", section=s.section,
                    offset=s.offset, rva=s.rva,
                    reason="Toolchain/SDK path reveals the compiler environment (e.g. Visual "
                           "Studio edition, Windows SDK version, or Linux cross-toolchain).",
                    remediation="Use deterministic build containers and strip default-lib paths "
                                "from link commands.",
                    tags=["compiler", "sdk"]))
        return self.dedupe(out)


@register
class CustomPatternsRule(Rule):
    RULE_ID = "custom_patterns"

    def run(self, d: PEData) -> List[Finding]:
        out = []
        for rule_id, patterns in self.config.extra_patterns.items():
            for spec in patterns:
                try:
                    rx = re.compile(spec["pattern"], re.IGNORECASE)
                except re.error:
                    continue
                sev = Severity.from_string(spec.get("severity", "medium"))
                for s in self.iter_strings(d):
                    for m in rx.finditer(s.value):
                        out.append(Finding(
                            type=f"custom:{rule_id}", severity=sev,
                            value=m.group(0)[:200],
                            location=f"String ({s.encoding})", section=s.section,
                            offset=s.offset, rva=s.rva,
                            confidence="high",
                            reason=spec.get("reason", "Custom detection rule matched."),
                            remediation=spec.get("remediation", "Review the matched value."),
                            tags=["custom"]))
        return self.dedupe(out)
