"""PE-OopsSec command-line interface."""

from __future__ import annotations

import argparse
import logging
import sys

from . import __version__
from .analyzer import analyze_file, analyze_paths
from .config import Config
from .findings import Severity, SEVERITY_ORDER
from .pe_parser import parse_file
from . import report as rep


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pe-oopssec",
        description="Static PE OPSEC analyzer — find information disclosure and "
                    "development artifacts in Windows PE binaries. "
                    "Read-only: never executes the analyzed file.")
    p.add_argument("--version", action="version", version=f"pe-oopssec {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="verbose output")
    p.add_argument("--debug", action="store_true", help="debug logging")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress detail output")
    p.add_argument("--config", metavar="FILE", help="custom rules config (JSON)")
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("analyze", help="full OPSEC analysis of one or more PE files")
    a.add_argument("files", nargs="+", help="PE files, directories or globs")
    a.add_argument("-r", "--recursive", action="store_true",
                   help="recurse into directories")
    a.add_argument("--json", metavar="FILE", help="write JSON report to file")
    a.add_argument("--csv", metavar="FILE", help="write CSV findings to file")
    a.add_argument("--html", metavar="FILE", help="write HTML report to file")
    a.add_argument("--min-severity", choices=[s.value for s in SEVERITY_ORDER],
                   help="only report findings at/above this severity")
    a.add_argument("--no-hash", action="store_true", help="skip hash output in summary")

    s = sub.add_parser("strings", help="list extracted strings (ASCII + UTF-16LE)")
    s.add_argument("file", help="PE file")
    s.add_argument("-n", "--min-length", type=int, default=5)
    s.add_argument("-u", "--unicode-only", action="store_true")
    s.add_argument("-a", "--ascii-only", action="store_true")
    s.add_argument("--offsets", action="store_true", help="show file offsets")

    m = sub.add_parser("metadata", help="show PE metadata summary")
    m.add_argument("file", help="PE file")

    return p


def _setup_logging(args):
    level = logging.WARNING
    if args.debug:
        level = logging.DEBUG
    elif args.verbose:
        level = logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")


def cmd_analyze(args) -> int:
    config = Config.load(args.config)
    min_sev = Severity.from_string(args.min_severity) if args.min_severity else None
    results = analyze_paths(args.files, recursive=args.recursive,
                            config=config, min_severity=min_sev)
    if not results:
        print("No files found to analyze.", file=sys.stderr)
        return 2

    rc = 0
    for i, r in enumerate(results):
        if i:
            print("\n" + "-" * 60 + "\n")
        print(rep.render_terminal(r, verbose=args.verbose, quiet=args.quiet))
        if r.risk_level in ("CRITICAL", "HIGH"):
            rc = 1
        elif rc == 0 and r.risk_level == "MEDIUM":
            rc = 1

    if args.json:
        rep.write_report(args.json, rep.render_json(results))
        print(f"\nJSON report written to {args.json}", file=sys.stderr)
    if args.csv:
        rep.write_report(args.csv, rep.render_csv(results))
        print(f"CSV report written to {args.csv}", file=sys.stderr)
    if args.html:
        rep.write_report(args.html, rep.render_html(results))
        print(f"HTML report written to {args.html}", file=sys.stderr)
    return rc


def cmd_strings(args) -> int:
    config = Config.load(args.config) if args.config else Config()
    d = parse_file(args.file, min_strlen=args.min_length)
    encs = []
    if not args.unicode_only:
        encs.append("ascii")
    if not args.ascii_only:
        encs.append("utf-16le")
    for s in d.strings:
        if s.encoding in encs and len(s.value) >= args.min_length:
            prefix = f"0x{s.offset:08x}  " if args.offsets else ""
            print(f"{prefix}[{s.encoding[:4]}] {s.value}")
    return 0


def cmd_metadata(args) -> int:
    d = parse_file(args.file)
    print(f"File:          {d.path}")
    print(f"Size:          {d.size} bytes")
    print(f"PE:            {'yes' if d.is_pe else 'no'}")
    if d.errors:
        print(f"Errors:        {'; '.join(d.errors)}")
    if not d.is_pe:
        return 1
    print(f"Architecture:  {d.architecture}")
    print(f"Subsystem:     {d.subsystem}")
    print(f"DLL:           {d.is_dll}   .NET: {d.is_dotnet}")
    print(f"Compiled:      {d.compile_timestamp or 'n/a'}")
    print(f"MD5:           {d.md5}")
    print(f"SHA1:          {d.sha1}")
    print(f"SHA256:        {d.sha256}")
    print(f"ImpHash:       {d.imphash or 'n/a'}")
    sections = ", ".join(f"{s['name']} (entropy {s['entropy']:.2f})" for s in d.sections)
    print(f"Sections:      {sections}")
    if d.overlay:
        print(f"Overlay:       {d.overlay['size']} bytes at offset 0x{d.overlay['offset']:x}")
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    _setup_logging(args)
    try:
        if args.command == "analyze":
            return cmd_analyze(args)
        if args.command == "strings":
            return cmd_strings(args)
        if args.command == "metadata":
            return cmd_metadata(args)
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        if args.debug:
            raise
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
