"""Streaming, incremental, rotation-aware JSONL ingestion for TraceVault."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from .db import purge_source
from .extractor import (
    dump_sanitized_json,
    extract_boundary_facts,
    extract_timestamp,
    redact_raw_text,
    sanitize_json_value,
)

PREFIX_HASH_MAX_BYTES = 4096


def _compute_head_sha256(path: Path, length: int) -> tuple[str, int]:
    if length <= 0:
        return ("", 0)
    with path.open("rb") as fh:
        chunk = fh.read(length)
    if not chunk:
        return ("", 0)
    return (hashlib.sha256(chunk).hexdigest(), len(chunk))


def discover_jsonl_files(targets: Iterable[str | Path], glob_pattern: str = "*.jsonl") -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in targets:
        p = Path(raw).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"Path does not exist: {raw}")
        if p.is_file():
            if p not in seen:
                seen.add(p)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob(glob_pattern)):
                if child.is_file():
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append(resolved)
    return found


def ingest_file(conn: sqlite3.Connection, file_path: str | Path) -> dict[str, Any]:
    """Incrementally ingest a single JSONL file into SQLite FTS5 + boundary_facts."""
    path = Path(file_path).expanduser().resolve()
    source_key = str(path)
    stat = path.stat()
    current_size = stat.st_size

    prev = conn.execute(
        "SELECT byte_offset, file_size, sha256_prefix, prefix_len, lines_indexed "
        "FROM sources WHERE source_path = ?",
        (source_key,),
    ).fetchone()

    reindexed = False
    start_offset = 0
    start_line_no = 1

    if prev is not None:
        prev_offset = int(prev["byte_offset"])
        prev_prefix_sha = str(prev["sha256_prefix"])
        prev_prefix_len = int(prev["prefix_len"])
        prev_lines = int(prev["lines_indexed"])

        if current_size < prev_offset:
            # File truncated
            reindexed = True
        elif prev_prefix_len > 0:
            cur_sha, cur_len = _compute_head_sha256(path, prev_prefix_len)
            if cur_len != prev_prefix_len or cur_sha != prev_prefix_sha:
                # File rotated or rewritten in place
                reindexed = True
            elif current_size == prev_offset:
                return {
                    "source_path": source_key,
                    "status": "up_to_date",
                    "reindexed": False,
                    "bytes_ingested": 0,
                    "events_ingested": 0,
                    "facts_extracted": 0,
                    "parse_warnings": 0,
                    "byte_offset": prev_offset,
                }
            else:
                start_offset = prev_offset
                start_line_no = prev_lines + 1
        elif current_size == 0 and prev_offset == 0:
            return {
                "source_path": source_key,
                "status": "up_to_date",
                "reindexed": False,
                "bytes_ingested": 0,
                "events_ingested": 0,
                "facts_extracted": 0,
                "parse_warnings": 0,
                "byte_offset": 0,
            }

    events_batch: list[tuple[str, int, int, str | None, str]] = []
    facts_batch: list[tuple[str, str, str, str, str, str, int, int, str | None, str]] = []
    warnings_batch: list[tuple[str, int, int, str, str]] = []

    offset = start_offset
    line_no = start_line_no
    events_count = 0
    facts_count = 0
    warnings_count = 0

    with conn:
        if reindexed:
            purge_source(conn, source_key)

        with path.open("rb") as fh:
            if start_offset > 0:
                fh.seek(start_offset)

            while True:
                raw_bytes = fh.readline()
                if not raw_bytes:
                    break
                line_offset = offset
                offset += len(raw_bytes)
                cur_line = line_no
                line_no += 1

                text_line = raw_bytes.decode("utf-8", errors="replace").strip()
                if not text_line:
                    continue

                try:
                    parsed = json.loads(text_line)
                except json.JSONDecodeError as exc:
                    safe_preview = redact_raw_text(text_line)[:240]
                    warnings_batch.append(
                        (source_key, cur_line, line_offset, str(exc), safe_preview)
                    )
                    warnings_count += 1
                    continue

                sanitized_obj = sanitize_json_value(parsed)
                ts = extract_timestamp(sanitized_obj)
                sanitized_text = dump_sanitized_json(sanitized_obj)

                events_batch.append((source_key, cur_line, line_offset, ts, sanitized_text))
                events_count += 1

                extracted = extract_boundary_facts(sanitized_obj, sanitized_text)
                for bf in extracted:
                    facts_batch.append(
                        (
                            bf.fact_type,
                            bf.fact_key,
                            bf.fact_value,
                            bf.normalized_value,
                            bf.severity,
                            source_key,
                            cur_line,
                            line_offset,
                            ts,
                            bf.context_snippet,
                        )
                    )
                    facts_count += 1

                if len(events_batch) >= 2000:
                    _flush_batches(conn, events_batch, facts_batch, warnings_batch)

        _flush_batches(conn, events_batch, facts_batch, warnings_batch)

        head_len = min(offset, PREFIX_HASH_MAX_BYTES)
        head_sha, actual_head_len = _compute_head_sha256(path, head_len)
        now = time.time()
        conn.execute(
            """
            INSERT INTO sources (
                source_path, byte_offset, file_size, sha256_prefix, prefix_len, lines_indexed, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_path) DO UPDATE SET
                byte_offset = excluded.byte_offset,
                file_size = excluded.file_size,
                sha256_prefix = excluded.sha256_prefix,
                prefix_len = excluded.prefix_len,
                lines_indexed = excluded.lines_indexed,
                updated_at = excluded.updated_at
            """,
            (source_key, offset, offset, head_sha, actual_head_len, line_no - 1, now),
        )

    return {
        "source_path": source_key,
        "status": "reindexed" if reindexed else "ingested",
        "reindexed": reindexed,
        "bytes_ingested": offset - start_offset,
        "events_ingested": events_count,
        "facts_extracted": facts_count,
        "parse_warnings": warnings_count,
        "byte_offset": offset,
    }


def _flush_batches(
    conn: sqlite3.Connection,
    events_batch: list[tuple[str, int, int, str | None, str]],
    facts_batch: list[tuple[str, str, str, str, str, str, int, int, str | None, str]],
    warnings_batch: list[tuple[str, int, int, str, str]],
) -> None:
    if events_batch:
        conn.executemany(
            """
            INSERT OR IGNORE INTO events (source_path, line_no, byte_offset, timestamp, sanitized_text)
            VALUES (?, ?, ?, ?, ?)
            """,
            events_batch,
        )
        events_batch.clear()
    if facts_batch:
        conn.executemany(
            """
            INSERT OR IGNORE INTO boundary_facts (
                fact_type, fact_key, fact_value, normalized_value, severity,
                source_path, line_no, byte_offset, timestamp, context_snippet
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            facts_batch,
        )
        facts_batch.clear()
    if warnings_batch:
        conn.executemany(
            """
            INSERT OR IGNORE INTO parse_warnings (source_path, line_no, byte_offset, error, raw_preview)
            VALUES (?, ?, ?, ?, ?)
            """,
            warnings_batch,
        )
        warnings_batch.clear()


def ingest_paths(
    conn: sqlite3.Connection,
    targets: Iterable[str | Path],
    glob_pattern: str = "*.jsonl",
) -> dict[str, Any]:
    t0 = time.perf_counter()
    files = discover_jsonl_files(targets, glob_pattern=glob_pattern)
    file_results = [ingest_file(conn, fp) for fp in files]
    elapsed = max(1e-9, time.perf_counter() - t0)

    total_events = sum(r["events_ingested"] for r in file_results)
    total_facts = sum(r["facts_extracted"] for r in file_results)
    total_bytes = sum(r["bytes_ingested"] for r in file_results)
    total_warnings = sum(r["parse_warnings"] for r in file_results)

    return {
        "files_scanned": len(files),
        "events_ingested": total_events,
        "facts_extracted": total_facts,
        "bytes_ingested": total_bytes,
        "parse_warnings": total_warnings,
        "elapsed_seconds": round(elapsed, 6),
        "events_per_second": round(total_events / elapsed, 1) if total_events > 0 else 0.0,
        "files": file_results,
    }
