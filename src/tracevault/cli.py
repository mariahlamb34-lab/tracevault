"""Command-line interface for TraceVault."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .auditor import audit_compaction, format_audit_report
from .db import (
    DEFAULT_DB_PATH,
    connect_db,
    format_pinned_facts_prompt,
    query_boundary_facts,
    resolve_db_path,
    search_events,
)
from .ingest import ingest_paths
from .mcp_server import serve_mcp_stdio


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tracevault",
        description=(
            "TraceVault — Zero-dependency SQLite FTS5 JSONL log indexer, "
            "boundary-fact pinner & compaction auditor."
        ),
    )
    parser.add_argument("--version", action="version", version=f"tracevault {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # tracevault ingest
    p_ingest = sub.add_parser(
        "ingest",
        help="Incrementally index JSONL files or directories and pin Boundary Facts.",
    )
    p_ingest.add_argument(
        "targets",
        nargs="+",
        metavar="file_or_dir",
        help="One or more JSONL files or directories to ingest.",
    )
    p_ingest.add_argument(
        "--db",
        default=None,
        help=f"SQLite index path (default: $TRACEVAULT_DB or {DEFAULT_DB_PATH}).",
    )
    p_ingest.add_argument(
        "--glob",
        default="*.jsonl",
        help="Glob pattern when scanning directories (default: *.jsonl).",
    )
    p_ingest.add_argument("--json", action="store_true", help="Emit JSON output.")

    # tracevault search
    p_search = sub.add_parser(
        "search",
        help="Search indexed JSONL events using SQLite FTS5 with BM25 ranking.",
    )
    p_search.add_argument("query", help="Search query (FTS5 expression or literal phrase).")
    p_search.add_argument("--db", default=None, help="SQLite index path.")
    p_search.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum results to return (default: 20).",
    )
    p_search.add_argument("--json", action="store_true", help="Emit JSON output.")

    # tracevault facts
    p_facts = sub.add_parser(
        "facts",
        help="List deduplicated pinned Boundary Facts or export a prompt block.",
    )
    p_facts.add_argument("--db", default=None, help="SQLite index path.")
    p_facts.add_argument(
        "--type",
        dest="fact_type",
        choices=[
            "idempotency_key",
            "digest",
            "wallet_or_tx",
            "http_boundary",
            "exit_code",
            "url",
        ],
        default=None,
        help="Filter by exact Boundary Fact type.",
    )
    p_facts.add_argument(
        "--severity",
        choices=["critical", "high", "info"],
        default=None,
        help="Minimum severity filter (critical, high, or info).",
    )
    p_facts.add_argument(
        "--export-prompt",
        action="store_true",
        help="Emit a deterministic Markdown 'Pinned Boundary Facts' prompt block.",
    )
    p_facts.add_argument("--json", action="store_true", help="Emit JSON output.")

    # tracevault audit
    p_audit = sub.add_parser(
        "audit",
        help=(
            "Bidirectionally audit a compacted handoff/summary file: verify pinned Boundary Facts "
            "are preserved AND positive status claims are grounded in facts or indexed logs."
        ),
    )
    p_audit.add_argument(
        "--summary",
        required=True,
        metavar="handoff.md",
        help="Path to the compacted summary or handoff Markdown/text file.",
    )
    p_audit.add_argument("--db", default=None, help="SQLite index path.")
    p_audit.add_argument(
        "--severity",
        choices=["critical", "high", "info"],
        default="high",
        help="Minimum Boundary Fact severity to audit (default: high).",
    )
    p_audit.add_argument(
        "--check-claims",
        dest="check_claims",
        action="store_true",
        default=True,
        help="Enable reverse claim-grounding verification on summary claims (default: enabled).",
    )
    p_audit.add_argument(
        "--no-claim-check",
        "--no-check-claims",
        dest="check_claims",
        action="store_false",
        help="Disable reverse claim-grounding verification.",
    )
    p_audit.add_argument(
        "--strict-claims",
        dest="strict_claims",
        action="store_true",
        default=True,
        help="Exit 2 when any ungrounded claim is detected (default: enabled).",
    )
    p_audit.add_argument(
        "--no-strict-claims",
        dest="strict_claims",
        action="store_false",
        help="Report ungrounded claims without failing exit code (exit 2 only on critical fact loss).",
    )
    p_audit.add_argument("--json", action="store_true", help="Emit JSON output.")

    # tracevault mcp
    p_mcp = sub.add_parser(
        "mcp",
        help="Run the zero-dependency MCP stdio server (JSON-RPC 2.0).",
    )
    p_mcp.add_argument("--db", default=None, help="Default SQLite index path.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "ingest":
            db_path = resolve_db_path(args.db)
            conn = connect_db(db_path)
            try:
                summary = ingest_paths(conn, args.targets, glob_pattern=args.glob)
            finally:
                conn.close()

            if args.json:
                print(json.dumps(summary, indent=2, ensure_ascii=False))
            else:
                print(
                    f"Indexed {summary['events_ingested']} event(s), "
                    f"pinned {summary['facts_extracted']} boundary fact(s) "
                    f"across {summary['files_scanned']} file(s) "
                    f"in {summary['elapsed_seconds']:.4f}s "
                    f"({summary['events_per_second']:.1f} lines/sec, "
                    f"warnings={summary['parse_warnings']}, db={db_path})"
                )
            return 0

        if args.command == "search":
            conn = connect_db(args.db)
            try:
                hits = search_events(conn, args.query, limit=args.limit)
            finally:
                conn.close()

            if args.json:
                print(json.dumps(hits, indent=2, ensure_ascii=False))
            else:
                if not hits:
                    print("No matching events.")
                for hit in hits:
                    ts_part = f" [{hit['timestamp']}]" if hit.get("timestamp") else ""
                    print(
                        f"{hit['source_path']}:{hit['line_no']} "
                        f"(offset={hit['byte_offset']}, bm25={hit['rank']:.4f}){ts_part}\n"
                        f"  {hit['snippet']}"
                    )
            return 0

        if args.command == "facts":
            conn = connect_db(args.db)
            try:
                facts = query_boundary_facts(
                    conn,
                    fact_type=args.fact_type,
                    min_severity=args.severity,
                )
            finally:
                conn.close()

            if args.json:
                print(json.dumps(facts, indent=2, ensure_ascii=False))
            elif args.export_prompt:
                sys.stdout.write(format_pinned_facts_prompt(facts))
            else:
                if not facts:
                    print("No boundary facts matched.")
                for f in facts:
                    occ = f" (x{f['occurrences']})" if f["occurrences"] > 1 else ""
                    print(
                        f"[{f['severity'].upper()}] {f['fact_type']} | "
                        f"{f['fact_key']}={f['fact_value']}{occ} "
                        f"@ {f['source_path']}:{f['line_no']} ({f['byte_offset']})"
                    )
            return 0

        if args.command == "audit":
            summary_file = Path(args.summary).expanduser().resolve()
            if not summary_file.is_file():
                print(f"Error: summary file not found: {args.summary}", file=sys.stderr)
                return 1
            summary_text = summary_file.read_text(encoding="utf-8")

            conn = connect_db(args.db)
            try:
                report = audit_compaction(
                    conn,
                    summary_text,
                    min_severity=args.severity,
                    summary_source=str(summary_file),
                    check_claims=args.check_claims,
                    strict_claims=args.strict_claims,
                )
            finally:
                conn.close()

            if args.json:
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                print(format_audit_report(report))
            return int(report["exit_code"])

        if args.command == "mcp":
            return serve_mcp_stdio(args.db)

    except Exception as exc:
        print(f"tracevault error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
