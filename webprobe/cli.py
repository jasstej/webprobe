"""CLI: argparse surface (spec §10), target normalization (spec §1),
validation → exit codes, prod-guard wiring, report dispatch (ADR-013).

M1 ships placeholder writers (JSON via ``dataclasses.asdict``, a terminal
table shell); M4 replaces them with the real ``webprobe/report/`` writers.
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

from webprobe import __version__
from webprobe.audit import AuditStage
from webprobe.cmdinj import CmdInjectionStage
from webprobe.crawl import CrawlStage
from webprobe.cve import CveStage
from webprobe.exposure import ExposureStage
from webprobe.fetcher import Fetcher
from webprobe.lfi import LfiStage
from webprobe.models import ExitCode, RunConfig, StageName, Target
from webprobe.nvd_client import NvdClient
from webprobe.osv_client import OsvClient
from webprobe.pipeline import Stage, StageFactory, UsageError, run_all
from webprobe.report import write_all
from webprobe.sqli import SqlmapStage
from webprobe.status import StatusStage
from webprobe.techdetect import TechDetectStage
from webprobe.xss import XssStage

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


# ---- input (spec §1) --------------------------------------------------------


def parse_target(raw: str) -> Target:
    """Normalize one raw input line into a :class:`Target`.

    No scheme → parse as ``https`` but keep ``scheme=None`` (the status stage
    tries https then http — spec §1). Lowercases the host, preserves explicit
    port, path, query, and fragment. Raises ``ValueError`` on unusable input
    (mapped to exit 2 by :func:`main`).
    """
    original = raw.strip()
    if not original:
        raise ValueError("empty target")
    if original.startswith("//"):
        parseable = "https:" + original
        scheme: str | None = None
    elif _SCHEME_RE.match(original):
        parseable = original
        scheme = original.split("://", 1)[0].lower()
    else:
        parseable = "https://" + original
        scheme = None
    parts = urlsplit(parseable)
    host = parts.hostname  # lowercased by urlsplit
    if not host:
        raise ValueError(f"no host in target: {raw!r}")
    if any(ch.isspace() for ch in host):
        raise ValueError(f"invalid host in target: {raw!r}")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in target: {raw!r}") from exc
    return Target(
        raw=original,
        scheme=scheme,
        host=host,
        port=port,
        path=parts.path,
        query=parts.query,
        fragment=parts.fragment,
    )


def load_targets(targets_file: Path | None, cli_targets: Sequence[str]) -> tuple[Target, ...]:
    """Combine ``-t`` file lines (full-line ``#`` comments skipped) + positional
    targets, normalized via :func:`parse_target`, then deduplicated
    first-occurrence-wins (QA M1 finding 4). Usage problems → UsageError."""
    raws: list[str] = list(cli_targets)
    if targets_file is not None:
        try:
            lines = targets_file.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise UsageError(f"cannot read targets file {targets_file}: {exc}") from exc
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            raws.append(stripped)
    parsed: list[Target] = []
    for raw in raws:
        try:
            parsed.append(parse_target(raw))
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
    if not parsed:
        raise UsageError("no targets given (use -t FILE and/or positional targets)")
    return _dedupe_targets(parsed)


def _dedupe_targets(targets: Sequence[Target]) -> tuple[Target, ...]:
    """Drop duplicate targets, keeping the first occurrence (QA M1 finding 4).

    Keyed on the *parsed* target's identity rather than the raw string, so
    ``example.com`` and ``https://example.com`` collapse to one entry.
    ``scheme=None`` means "try https first", so it dedupes against explicit
    ``https``; explicit ``http`` stays distinct (it probes a different scheme).
    """
    seen: set[tuple[str, str, int | None, str, str, str]] = set()
    unique: list[Target] = []
    for target in targets:
        key = (
            target.scheme or "https",
            target.host,
            target.port,
            target.path,
            target.query,
            target.fragment,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(target)
    return tuple(unique)


# ---- configuration ----------------------------------------------------------


def build_config(args: argparse.Namespace) -> RunConfig:
    """Validate flags → RunConfig. Conflicts/invalid values → UsageError (exit 2)."""
    if args.cve_only and args.no_cve:
        raise UsageError("--cve-only cannot be combined with --no-cve")
    if args.threads < 1:
        raise UsageError("--threads must be >= 1")
    if args.timeout <= 0:
        raise UsageError("--timeout must be > 0")
    if args.crawl_depth < 0:
        raise UsageError("--crawl-depth must be >= 0")
    if args.max_pages < 1 or args.max_params < 1:
        raise UsageError("--max-pages and --max-params must be >= 1")
    out_dir = Path(args.out_dir).expanduser()
    _validate_out_dir(out_dir)
    disabled: set[StageName] = set()
    if args.no_xss:
        disabled.add("xss")
    if args.no_sqli:
        disabled.add("sqli")
    if args.no_cve:
        disabled.add("cve")
    if args.no_crawl:
        disabled.add("crawl")
    return RunConfig(
        mode=args.mode,
        timeout=args.timeout,
        threads=args.threads,
        crawl_depth=args.crawl_depth,
        max_pages=args.max_pages,
        max_params=args.max_params,
        time_based=args.time_based,
        allow_post=args.post,
        allow_prod=args.allow_prod,
        unsafe_destructive=args.unsafe_destructive,
        cve_only=args.cve_only,
        disabled=frozenset(disabled),
        out_dir=out_dir,
        user_agent=f"webprobe/{__version__}",
    )


def _validate_out_dir(out_dir: Path) -> None:
    """Report files only under ``reports/`` (OWASP A08)."""
    resolved = out_dir.resolve()
    reports_root = (Path.cwd() / "reports").resolve()
    if resolved != reports_root and not resolved.is_relative_to(reports_root):
        raise UsageError(f"-o must resolve under reports/ (got {out_dir})")


# ---- argument parser --------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webprobe",
        description=(
            "Website status, tech-stack, known-CVE, and security probe with "
            "terminal/JSON/HTML reports."
        ),
    )
    parser.add_argument(
        "-t",
        "--targets-file",
        metavar="FILE",
        type=Path,
        default=None,
        help="file with one target per line (# comments allowed)",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="target(s): bare domain, subdomain, or full URL",
    )
    parser.add_argument(
        "-o",
        "--out-dir",
        metavar="DIR",
        default="reports/out",
        help="report output directory (must be under reports/, default: reports/out)",
    )
    parser.add_argument(
        "--mode",
        choices=("safe", "full"),
        default="safe",
        help="safe = read-only recon (default); full = payload testing (dev/staging)",
    )
    parser.add_argument(
        "--allow-prod",
        action="store_true",
        help="skip the prod-guard confirmation in full mode (ADR-013)",
    )
    parser.add_argument("--crawl-depth", type=int, default=5, metavar="N")
    parser.add_argument("--max-pages", type=int, default=300, metavar="N")
    parser.add_argument("--max-params", type=int, default=1000, metavar="N")
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        metavar="N",
        help="global async request concurrency (default: 10)",
    )
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS")
    parser.add_argument(
        "--time-based",
        action=argparse.BooleanOptionalAction,
        default=True,
        dest="time_based",
        help="time-based SQLi/cmd-injection checks (default: on; --no-time-based off, ADR-018c)",
    )
    parser.add_argument(
        "--unsafe-destructive",
        action="store_true",
        help="reserved escape hatch (ADR-004): banner only, no destructive payloads ship",
    )
    parser.add_argument("--no-xss", action="store_true", help="skip the XSS stage")
    parser.add_argument("--no-sqli", action="store_true", help="skip the SQLi stage")
    parser.add_argument("--no-cve", action="store_true", help="skip the CVE stage")
    parser.add_argument("--no-crawl", action="store_true", help="skip the crawl stage")
    parser.add_argument(
        "--cve-only",
        action="store_true",
        help="run only status + techdetect + cve (ADR-012)",
    )
    parser.add_argument(
        "--post",
        action="store_true",
        help="allow POST form testing in payload stages (ADR-018b)",
    )
    return parser


# ---- entry point -------------------------------------------------------------


def main(
    argv: Sequence[str] | None = None,
    *,
    stage_factories: Mapping[StageName, StageFactory] | None = None,
    is_tty: bool | None = None,  # None → real stdin TTY; test injection point
) -> int:
    """Parse args, run the pipeline, write placeholder reports → exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        config = build_config(args)
        targets = load_targets(args.targets_file, args.targets)
    except UsageError as exc:
        print(f"webprobe: error: {exc}", file=sys.stderr)
        return int(ExitCode.USAGE)
    if config.unsafe_destructive:
        _print_unsafe_banner()
    factories = stage_factories if stage_factories is not None else _default_stage_factories()
    try:
        report = asyncio.run(
            run_all(
                targets,
                config,
                stage_factories=factories,
                is_tty=is_tty,
            )
        )
    except UsageError as exc:
        print(f"webprobe: error: {exc}", file=sys.stderr)
        return int(ExitCode.USAGE)
    except Exception as exc:  # unhandled runtime failure → exit 3 (ADR-013)
        print(f"webprobe: runtime failure: {exc}", file=sys.stderr)
        return int(ExitCode.FAILURE)
    # A run where no stage executed must not read as clean (QA M1 finding 2).
    if report.targets and all(not item.stages for item in report.targets):
        _safe_print(
            "webprobe: no stages ran — check stage registration",
            sys.stderr,
        )
    try:
        write_all(report, config.out_dir)
    except Exception as exc:  # OSError or unexpected → exit 3 (ADR-013)
        _safe_print(f"webprobe: report write failed: {exc}", sys.stderr)
        return int(ExitCode.FAILURE)
    return int(report.exit_code)


def _default_stage_factories() -> Mapping[StageName, StageFactory]:
    """Register every implemented stage; cve builds its OSV/NVD clients once."""

    def _cve(fetcher: Fetcher, config: RunConfig) -> Stage:
        return CveStage(config, OsvClient(fetcher), NvdClient(fetcher))

    return {
        "status": lambda fetcher, config: StatusStage(fetcher, config),
        "techdetect": lambda fetcher, config: TechDetectStage(fetcher, config),
        "exposure": lambda fetcher, config: ExposureStage(fetcher, config),
        "cve": _cve,
        "crawl": lambda fetcher, config: CrawlStage(fetcher, config),
        "audit": lambda fetcher, config: AuditStage(fetcher, config),
        "xss": lambda fetcher, config: XssStage(fetcher, config),
        "sqli": lambda fetcher, config: SqlmapStage(fetcher, config),
        "lfi": lambda fetcher, config: LfiStage(fetcher, config),
        "cmdinj": lambda fetcher, config: CmdInjectionStage(fetcher, config),
    }


def _print_unsafe_banner() -> None:
    """ADR-004: the flag parses and warns; this build ships no destructive data."""
    print(
        "WARNING: --unsafe-destructive requested (ADR-004).\n"
        "This build ships NO destructive payloads; the flag is recorded in the "
        "report only.",
        file=sys.stderr,
    )


def _safe_print(text: str, file: TextIO | None = None) -> None:
    """Write ``text`` + newline, encoding-robustly (QA M1 finding 1).

    Under a non-UTF-8 stream (e.g. ``LC_ALL=C PYTHONUTF8=0``) target- or
    brand-derived characters (the em-dash in the terminal table) raise
    ``UnicodeEncodeError`` on ``print`` and escape as a traceback with a
    mismatched exit code. Re-encode with ``errors="replace"`` so report output
    can never raise on stdout/stderr.
    """
    stream = sys.stdout if file is None else file
    line = text + "\n"
    try:
        stream.write(line)
    except UnicodeEncodeError:
        # TextIOWrapper encodes the whole line before touching the buffer, so
        # nothing was written yet — retry with replacement characters.
        encoding = stream.encoding or "ascii"
        stream.write(line.encode(encoding, errors="replace").decode(encoding))
