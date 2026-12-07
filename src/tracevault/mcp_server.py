"""Zero-dependency MCP stdio server (JSON-RPC 2.0) for TraceVault."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .auditor import audit_compaction
from .db import (
    connect_db,
    format_pinned_facts_prompt,
    query_boundary_facts,
    resolve_db_path,
    search_events,
)
from .ingest import ingest_paths

DEFAULT_PROTOCOL_VERSION = "2024-11-05"


def get_mcp_tools_schema() -> list[dict[str, Any]]:
    return [
        {
            "name": "tracevault_ingest",
            "description": (
                "Incrementally ingest JSONL files or directories into TraceVault's "
                "SQLite FTS5 store and extract secret-redacted Boundary Facts."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "JSONL file or directory paths to ingest.",
                    },
                    "glob": {
                        "type": "string",
                        "default": "*.jsonl",
                        "description": "Glob pattern when scanning directories.",
                    },
                    "db_path": {
                        "type": "string",
                        "description": "Optional override for SQLite database path.",
                    },
                },
                "required": ["paths"],
                "additionalProperties": False,
            },
        },
        {
            "name": "tracevault_search",
            "description": (
                "Search raw sanitized JSONL events using SQLite FTS5 with BM25 ranking, "
                "returning exact source_path, line_no, byte_offset, snippet, and timestamp."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "FTS5 or literal search query.",
                    },
                    "limit": {
                        "type": "integer",
                        "default": 20,
                        "minimum": 1,
                        "maximum": 200,
                    },
                    "db_path": {
                        "type": "string",
                        "description": "Optional override for SQLite database path.",
                    },
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
        {
            "name": "tracevault_facts",
            "description": (
                "List deduplicated pinned Boundary Facts (idempotency keys, digests, "
                "wallets/txs, HTTP boundaries, exit codes, URLs) or export a prompt block."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fact_type": {
                        "type": "string",
                        "enum": [
                            "idempotency_key",
                            "digest",
                            "wallet_or_tx",
                            "http_boundary",
                            "exit_code",
                            "url",
                        ],
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "info"],
                    },
                    "export_prompt": {
                        "type": "boolean",
                        "default": False,
                        "description": "Return a Markdown Pinned Boundary Facts prompt block.",
                    },
                    "db_path": {
                        "type": "string",
                        "description": "Optional override for SQLite database path.",
                    },
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "tracevault_audit",
            "description": (
                "Bidirectionally audit a compacted summary or handoff file: verify pinned "
                "Boundary Facts (preserved, mutated_or_truncated, dropped) AND run reverse "
                "claim-grounding on positive status claims against pinned facts and raw log events."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "summary_path": {
                        "type": "string",
                        "description": "Path to compacted handoff/summary Markdown or text file.",
                    },
                    "summary_text": {
                        "type": "string",
                        "description": "Inline compacted summary text (alternative to summary_path).",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "info"],
                        "default": "high",
                    },
                    "check_claims": {
                        "type": "boolean",
                        "default": True,
                        "description": (
                            "Run reverse claim-grounding verification on positive status claims "
                            "in the summary (default: true)."
                        ),
                    },
                    "strict_claims": {
                        "type": "boolean",
                        "default": True,
                        "description": (
                            "Fail audit (ok=false, exit_code=2) if any ungrounded claim is detected "
                            "(default: true)."
                        ),
                    },
                    "db_path": {
                        "type": "string",
                        "description": "Optional override for SQLite database path.",
                    },
                },
                "additionalProperties": False,
            },
        },
    ]


def _dispatch_tool_call(
    name: str, arguments: dict[str, Any], default_db: Path
) -> tuple[dict[str, Any], bool]:
    target_db = resolve_db_path(arguments.get("db_path") or default_db)

    if name == "tracevault_ingest":
        paths = arguments.get("paths")
        if not isinstance(paths, list) or not paths:
            raise ValueError("'paths' must be a non-empty list of file or directory paths")
        glob_pat = str(arguments.get("glob") or "*.jsonl")
        conn = connect_db(target_db)
        try:
            res = ingest_paths(conn, paths, glob_pattern=glob_pat)
        finally:
            conn.close()
        return (
            {
                "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                "structuredContent": res,
                "isError": False,
            },
            False,
        )

    if name == "tracevault_search":
        query = arguments.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ValueError("'query' must be a non-empty string")
        limit = int(arguments.get("limit") or 20)
        conn = connect_db(target_db)
        try:
            hits = search_events(conn, query, limit=limit)
        finally:
            conn.close()
        payload = {"query": query, "count": len(hits), "results": hits}
        return (
            {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "structuredContent": payload,
                "isError": False,
            },
            False,
        )

    if name == "tracevault_facts":
        fact_type = arguments.get("fact_type")
        severity = arguments.get("severity")
        export_prompt = bool(arguments.get("export_prompt", False))
        conn = connect_db(target_db)
        try:
            facts = query_boundary_facts(conn, fact_type=fact_type, min_severity=severity)
        finally:
            conn.close()
        if export_prompt:
            prompt_md = format_pinned_facts_prompt(facts)
            payload = {"count": len(facts), "prompt_markdown": prompt_md, "facts": facts}
            return (
                {
                    "content": [{"type": "text", "text": prompt_md}],
                    "structuredContent": payload,
                    "isError": False,
                },
                False,
            )
        payload = {"count": len(facts), "facts": facts}
        return (
            {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "structuredContent": payload,
                "isError": False,
            },
            False,
        )

    if name == "tracevault_audit":
        summary_path = arguments.get("summary_path")
        summary_text = arguments.get("summary_text")
        if summary_path:
            sp = Path(str(summary_path)).expanduser().resolve()
            summary_body = sp.read_text(encoding="utf-8")
            source_label = str(sp)
        elif isinstance(summary_text, str):
            summary_body = summary_text
            source_label = "<inline>"
        else:
            raise ValueError("Provide either 'summary_path' or 'summary_text'")

        severity = str(arguments.get("severity") or "high")
        check_claims = (
            bool(arguments["check_claims"])
            if "check_claims" in arguments
            else True
        )
        strict_claims = (
            bool(arguments["strict_claims"])
            if "strict_claims" in arguments
            else True
        )
        conn = connect_db(target_db)
        try:
            report = audit_compaction(
                conn,
                summary_body,
                min_severity=severity,
                summary_source=source_label,
                check_claims=check_claims,
                strict_claims=strict_claims,
            )
        finally:
            conn.close()
        return (
            {
                "content": [{"type": "text", "text": json.dumps(report, indent=2)}],
                "structuredContent": report,
                "isError": False,
            },
            False,
        )

    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_message(
    msg: dict[str, Any], default_db: Path
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request or notification."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) else None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
        }

    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params") or {}

    # JSON-RPC notifications (no 'id') never produce a response
    if not has_id:
        return None

    if method == "initialize":
        requested_version = (
            params.get("protocolVersion")
            if isinstance(params, dict) and isinstance(params.get("protocolVersion"), str)
            else DEFAULT_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": requested_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "tracevault", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": get_mcp_tools_schema()},
        }

    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing tool 'name' in params"},
            }
        tool_name = params["name"]
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool 'arguments' must be an object"},
            }
        try:
            result_obj, _ = _dispatch_tool_call(tool_name, tool_args, default_db)
            return {"jsonrpc": "2.0", "id": req_id, "result": result_obj}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read either a newline-delimited JSON message or a Content-Length framed message."""
    while True:
        line = stream.readline()
        if not line:
            return (None, "eof")
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            # Consume remaining headers until blank line
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return (json.loads(body.decode("utf-8")), "content-length")

        return (json.loads(stripped.decode("utf-8")), "line")


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header)
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_mcp_stdio(db_path: str | Path | None = None) -> int:
    default_db = resolve_db_path(db_path)
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        try:
            msg, framing = _read_message(in_stream)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(out_stream, err_resp, "line")
            continue

        if msg is None:
            return 0

        resp = handle_jsonrpc_message(msg, default_db)
        if resp is not None:
            _write_message(out_stream, resp, framing)
