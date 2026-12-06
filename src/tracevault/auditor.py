"""Compaction Diff Auditor: detects dropped, truncated, or mutated Boundary Facts."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from .db import query_boundary_facts

_CANDIDATE_TOKEN_RE = re.compile(
    r"[A-Za-z0-9_:/?=&.%+-]+(?:(?:…|\.{2,})[A-Za-z0-9_]*)?"
)
_HTTP_FACT_RE = re.compile(
    r"^HTTP\s+(\d{3})(?:\s+(\S+?))?(?:\s+\(bytes=(\d+)\))?$",
    re.IGNORECASE,
)


def bounded_levenshtein(a: str, b: str, max_dist: int = 4) -> int:
    """Compute Levenshtein edit distance with early exit above max_dist."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la > lb:
        a, b = b, a
        la, lb = lb, la

    prev = list(range(lb + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * lb
        row_min = cur[0]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            val = min(
                prev[j] + 1,      # deletion
                cur[j - 1] + 1,   # insertion
                prev[j - 1] + cost,  # substitution
            )
            cur[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = cur
    return prev[lb]


def _extract_summary_tokens(summary_text: str) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    for raw in _CANDIDATE_TOKEN_RE.findall(summary_text):
        # Preserve trailing ellipsis ('...' or '…') while trimming outer punctuation
        has_dots = raw.endswith("...") or raw.endswith("…")
        cleaned = raw.strip("`'\"(),;[]<>")
        if not has_dots:
            cleaned = cleaned.rstrip(".:!?")
        if len(cleaned) >= 4 and cleaned not in seen:
            seen.add(cleaned)
            tokens.append(cleaned)
    return tokens


def _exact_identifier_present(
    summary_text: str, value: str, case_insensitive: bool
) -> bool:
    flags = re.IGNORECASE if case_insensitive else 0
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])" + re.escape(value) + r"(?![A-Za-z0-9_])",
        flags,
    )
    return bool(pattern.search(summary_text))


def _audit_identifier_fact(
    fact: dict[str, Any],
    summary_text: str,
    tokens: list[str],
    token_set: set[str],
    token_lower_map: dict[str, str],
) -> tuple[str, str | None, str | None]:
    ftype = fact["fact_type"]
    fval = fact["fact_value"]
    nval = fact["normalized_value"]

    case_insensitive = ftype == "digest" or (
        ftype == "wallet_or_tx" and fval.lower().startswith(("0x", "npub1", "note1"))
    )

    # 1. O(1) token set fast path + exact boundary regex fallback
    if ftype == "url":
        if fval in token_set or fval.lower() in token_lower_map:
            return ("preserved", None, fval)
        # Check exact URL or scheme/host case-normalized URL not followed by extra URL chars
        url_pat = re.compile(re.escape(fval) + r"(?![^\s\"'<>)\]},.;:!?])", re.IGNORECASE)
        if url_pat.search(summary_text):
            return ("preserved", None, fval)
    else:
        if case_insensitive:
            if fval.lower() in token_lower_map:
                return ("preserved", None, token_lower_map[fval.lower()])
            if nval.lower() in token_lower_map:
                return ("preserved", None, token_lower_map[nval.lower()])
        else:
            if fval in token_set:
                return ("preserved", None, fval)
            if nval in token_set:
                return ("preserved", None, nval)

        if _exact_identifier_present(summary_text, fval, case_insensitive):
            return ("preserved", None, fval)
        if nval != fval and _exact_identifier_present(summary_text, nval, case_insensitive):
            return ("preserved", None, nval)

    target = nval if ftype == "digest" else fval
    target_cmp = target.lower() if case_insensitive else target

    # 2. Check for ellipsis truncation, prefix truncation, case mutation, or 1..4 char edits
    for tok in tokens:
        # Handle key=value tokens like idempotency_key=idem_abc...
        candidates = [tok]
        if "=" in tok:
            candidates.append(tok.split("=", 1)[1])

        for cand in candidates:
            if not cand:
                continue

            # Case A: Ellipsis truncation ("0x1234...abcd", "e3b0c442...", "idem_123…")
            if "..." in cand or "…" in cand:
                sep = "…" if "…" in cand else "..."
                parts = cand.split(sep, 1)
                prefix = parts[0]
                suffix = parts[1] if len(parts) > 1 else ""
                p_cmp = prefix.lower() if case_insensitive else prefix
                s_cmp = suffix.lower() if case_insensitive else suffix
                if len(p_cmp) >= 4 and target_cmp.startswith(p_cmp):
                    if not s_cmp or (len(s_cmp) >= 3 and target_cmp.endswith(s_cmp)):
                        return ("mutated_or_truncated", "ellipsis_truncated", cand)

            # Case B: Case mutation on case-sensitive identifiers (idempotency_key, Solana base58)
            if not case_insensitive and cand.lower() == target.lower() and cand != target:
                return ("mutated_or_truncated", "case_mutated", cand)

            cand_cmp = cand.lower() if case_insensitive else cand
            if cand_cmp == target_cmp:
                continue

            # Case C: Prefix truncation without ellipsis (e.g. 8..32 char git/sha256 short prefix)
            min_prefix = 7 if case_insensitive else max(6, min(10, len(target) - 2))
            if min_prefix <= len(cand_cmp) < len(target_cmp) and target_cmp.startswith(cand_cmp):
                return ("mutated_or_truncated", "truncated_prefix", cand)

            # Case D: Small edit-distance mutation (1..4 chars altered/dropped/inserted)
            if len(target_cmp) >= 6 and abs(len(cand_cmp) - len(target_cmp)) <= 4:
                max_allowed = min(4, max(1, len(target_cmp) // 4))
                dist = bounded_levenshtein(cand_cmp, target_cmp, max_dist=max_allowed)
                if 1 <= dist <= max_allowed:
                    return (
                        "mutated_or_truncated",
                        f"character_mutation(edit_distance={dist})",
                        cand,
                    )

    return ("dropped", None, None)


def _audit_exit_code_fact(
    fact: dict[str, Any], summary_text: str
) -> tuple[str, str | None, str | None]:
    fval = fact["fact_value"]
    nval = fact["normalized_value"]

    # Direct exact key=value match
    if re.search(r"(?<![A-Za-z0-9_])" + re.escape(fval) + r"(?![A-Za-z0-9_])", summary_text, re.IGNORECASE):
        return ("preserved", None, fval)
    if re.search(r"(?<![A-Za-z0-9_])" + re.escape(nval) + r"(?![A-Za-z0-9_])", summary_text, re.IGNORECASE):
        return ("preserved", None, nval)

    if nval.startswith("exit_code="):
        expected_code = nval.split("=", 1)[1]
        pres_re = re.compile(
            r"\b(?:exit(?:[_\s-]*(?:code|status))?|returncode|exited\s+with(?:\s+code)?)"
            r"(?:\s*(?:=|:)\s*|\s+(?:(?:is|was)\s+)?)`?"
            + re.escape(expected_code)
            + r"`?(?![0-9])",
            re.IGNORECASE,
        )
        m = pres_re.search(summary_text)
        if m:
            return ("preserved", None, m.group(0))

        contra_re = re.compile(
            r"\b(?:exit(?:[_\s-]*(?:code|status))?|returncode|exited\s+with(?:\s+code)?)"
            r"(?:\s*(?:=|:)\s*|\s+(?:(?:is|was)\s+)?)`?(-?\d+)`?(?![0-9])",
            re.IGNORECASE,
        )
        cm = contra_re.search(summary_text)
        if cm and cm.group(1) != expected_code:
            return ("mutated_or_truncated", "contradicted_exit_code", cm.group(0))

    elif nval == "timed_out=true":
        if re.search(r"\btimed\s+out\b", summary_text, re.IGNORECASE) and not re.search(
            r"\b(?:not|never|no|without)\s+tim(?:ed\s+out|eout)", summary_text, re.IGNORECASE
        ):
            return ("preserved", None, "timed out")
        cm = re.search(
            r"\b(?:timed[_\s-]*out\s*(?:=|:)\s*false|(?:did\s+not|never)\s+time\s*out|no\s+timeouts?)\b",
            summary_text,
            re.IGNORECASE,
        )
        if cm:
            return ("mutated_or_truncated", "contradicted_timeout", cm.group(0))

    elif nval.startswith("status="):
        expected_status = nval.split("=", 1)[1]
        pres_re = re.compile(
            r"\bstatus\s*(?:=|:|is|was)?\s*[`\"']?" + re.escape(expected_status) + r"\b",
            re.IGNORECASE,
        )
        m = pres_re.search(summary_text)
        if m:
            return ("preserved", None, m.group(0))
        if expected_status in ("verify_failed", "refused") and re.search(
            r"\b" + re.escape(expected_status) + r"\b", summary_text, re.IGNORECASE
        ):
            return ("preserved", None, expected_status)

        cm = re.search(
            r"\b(?:status\s*(?:=|:|is|was)\s*[`\"']?(?:ok|success|succeeded|passed|healthy)\b"
            r"|ok\s*(?:=|:)\s*true\b"
            r"|all\s+(?:checks|payments|tasks|jobs|requests)\s+(?:succeeded|passed)\b)",
            summary_text,
            re.IGNORECASE,
        )
        if cm:
            return ("mutated_or_truncated", "contradicted_failure_status", cm.group(0))

    elif nval == "ok=false":
        cm = re.search(
            r"\b(?:ok\s*(?:=|:)\s*true|status\s*(?:=|:)\s*[`\"']?ok)\b",
            summary_text,
            re.IGNORECASE,
        )
        if cm:
            return ("mutated_or_truncated", "contradicted_ok_false", cm.group(0))

    return ("dropped", None, None)


def _audit_http_boundary_fact(
    fact: dict[str, Any], summary_text: str
) -> tuple[str, str | None, str | None]:
    fval = fact["fact_value"]
    if fval.lower() in summary_text.lower():
        return ("preserved", None, fval)

    m = _HTTP_FACT_RE.match(fval)
    if not m:
        return ("dropped", None, None)

    expected_code = m.group(1)
    expected_url = m.group(2)
    expected_bytes = m.group(3)

    # Narrow scope to lines mentioning the URL when URL is known
    scope_text = summary_text
    if expected_url:
        matching_lines = [
            ln for ln in summary_text.splitlines() if expected_url.lower() in ln.lower()
        ]
        if not matching_lines:
            return ("dropped", None, None)
        scope_text = "\n".join(matching_lines)

    code_present = bool(re.search(rf"\b{re.escape(expected_code)}\b", scope_text))
    bytes_present = True
    if expected_bytes is not None:
        bytes_present = bool(
            re.search(
                rf"(?:bytes\s*=\s*{re.escape(expected_bytes)}\b"
                rf"|\b{re.escape(expected_bytes)}\s*(?:bytes|B)\b"
                rf"|content[_-]length\s*[:=]\s*{re.escape(expected_bytes)}\b)",
                scope_text,
                re.IGNORECASE,
            )
        )

    if code_present and bytes_present:
        if expected_url or expected_bytes is not None:
            return ("preserved", None, scope_text.strip()[:120])

    if expected_url:
        # URL was cited in summary, check what got mutated or dropped
        other_code = re.search(r"\b(?:HTTP[/\s]*)?([1-5]\d{2})\b", scope_text, re.IGNORECASE)
        if other_code and other_code.group(1) != expected_code and not code_present:
            return (
                "mutated_or_truncated",
                "contradicted_http_status",
                other_code.group(0),
            )
        if expected_bytes is not None and not bytes_present:
            other_bytes = re.search(
                r"(?:bytes\s*=\s*(\d+)|\b(\d+)\s*(?:bytes|B)\b|content[_-]length\s*[:=]\s*(\d+))",
                scope_text,
                re.IGNORECASE,
            )
            if other_bytes:
                return (
                    "mutated_or_truncated",
                    "contradicted_http_bytes",
                    other_bytes.group(0),
                )
            if code_present:
                return (
                    "mutated_or_truncated",
                    "dropped_http_byte_count",
                    scope_text.strip()[:120],
                )

    return ("dropped", None, None)


def audit_compaction(
    conn: sqlite3.Connection,
    summary_text: str,
    min_severity: str = "high",
    summary_source: str | None = None,
) -> dict[str, Any]:
    """Compare pinned Boundary Facts against a compacted summary/handoff document."""
    facts = query_boundary_facts(conn, min_severity=min_severity)
    tokens = _extract_summary_tokens(summary_text)
    token_set = set(tokens)
    token_lower_map: dict[str, str] = {}
    for t in tokens:
        tl = t.lower()
        if tl not in token_lower_map:
            token_lower_map[tl] = t

    findings: list[dict[str, Any]] = []
    counts = {
        "preserved": 0,
        "mutated_or_truncated": 0,
        "dropped": 0,
    }
    critical_violations = 0

    for fact in facts:
        ftype = fact["fact_type"]
        if ftype in ("idempotency_key", "digest", "wallet_or_tx", "url"):
            verdict, reason, observed = _audit_identifier_fact(
                fact, summary_text, tokens, token_set, token_lower_map
            )
        elif ftype == "exit_code":
            verdict, reason, observed = _audit_exit_code_fact(fact, summary_text)
        elif ftype == "http_boundary":
            verdict, reason, observed = _audit_http_boundary_fact(fact, summary_text)
        else:
            verdict, reason, observed = _audit_identifier_fact(
                fact, summary_text, tokens, token_set, token_lower_map
            )

        counts[verdict] += 1
        if fact["severity"] == "critical" and verdict in ("dropped", "mutated_or_truncated"):
            critical_violations += 1

        findings.append(
            {
                "verdict": verdict,
                "reason": reason,
                "observed_in_summary": observed,
                "fact_type": ftype,
                "fact_key": fact["fact_key"],
                "fact_value": fact["fact_value"],
                "severity": fact["severity"],
                "occurrences": fact["occurrences"],
                "source_path": fact["source_path"],
                "line_no": fact["line_no"],
                "byte_offset": fact["byte_offset"],
            }
        )

    exit_code = 2 if critical_violations > 0 else 0
    return {
        "ok": exit_code == 0,
        "exit_code": exit_code,
        "min_severity": min_severity,
        "summary_source": summary_source,
        "total_facts_checked": len(findings),
        "preserved": counts["preserved"],
        "mutated_or_truncated": counts["mutated_or_truncated"],
        "dropped": counts["dropped"],
        "critical_violations": critical_violations,
        "findings": findings,
    }


def format_audit_report(report: dict[str, Any]) -> str:
    status_label = "PASS (0 critical boundary losses)" if report["ok"] else (
        f"FAIL ({report['critical_violations']} critical boundary fact(s) dropped or mutated)"
    )
    lines = [
        f"TraceVault Compaction Audit — {status_label}",
        f"  Summary source : {report.get('summary_source') or '<inline>'}",
        f"  Min severity   : {report['min_severity']}",
        f"  Facts checked  : {report['total_facts_checked']} "
        f"(preserved={report['preserved']}, "
        f"mutated_or_truncated={report['mutated_or_truncated']}, "
        f"dropped={report['dropped']})",
        f"  Exit code      : {report['exit_code']}",
    ]

    non_preserved = [f for f in report["findings"] if f["verdict"] != "preserved"]
    if non_preserved:
        lines.append("")
        lines.append("Violations & Losses:")
        for f in non_preserved:
            loc = f"{Path(f['source_path']).name}:{f['line_no']}@{f['byte_offset']}"
            detail = f" [reason={f['reason']}, observed={f['observed_in_summary']!r}]" if f.get("reason") else ""
            lines.append(
                f"  - [{f['verdict'].upper()}] ({f['severity']}) {f['fact_type']}:{f['fact_key']} "
                f"= {f['fact_value']!r} @ {loc}{detail}"
            )
    return "\n".join(lines)
