"""Bidirectional Compaction Auditor: forward Boundary-Fact diffing & reverse claim-grounding."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from .db import query_boundary_facts
from .extractor import normalize_key

_CANDIDATE_TOKEN_RE = re.compile(
    r"[A-Za-z0-9_:/?=&.%+-]+(?:(?:…|\.{2,})[A-Za-z0-9_]*)?"
)
_HTTP_FACT_RE = re.compile(
    r"^HTTP\s+(\d{3})(?:\s+(\S+?))?(?:\s+\(bytes=(\d+)\))?$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Reverse Claim-Grounding Patterns & Guards
# ---------------------------------------------------------------------------

_PINNED_BLOCK_LINE_RE = re.compile(
    r"^\s*(?:"
    r"##\s+Pinned Boundary Facts\b"
    r"|###\s+Severity:\s+"
    r"|-\s+\[(?:idempotency_key|digest|wallet_or_tx|http_boundary|exit_code|url)\]\s+"
    r")",
    re.IGNORECASE,
)
_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_UNCHECKED_TASK_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+\[\s*\]")
_LIST_PREFIX_RE = re.compile(r"^\s*(?:>+\s*)*(?:#+\s+|(?:[-*+]|\d+\.)\s+(?:\[[xX]\]\s+)?)")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_INLINE_URL_RE = re.compile(r"\b(?:https?|wss)://[^\s\"'<>)}\]`]+", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(r"(?<!\be\.g)(?<!\bi\.e)(?<=[.!?])\s+|;\s+|\s+[—–]\s+|\s+--\s+")

_CLAUSE_NON_CLAIM_PREFIX_RE = re.compile(
    r"^\s*(?:"
    r"(?:TODO|FIXME|NEXT|PLANNED|PENDING|BLOCKED|WIP|GOAL|PLAN|UPCOMING|REMAINING|ACTION\s+ITEM)\s*[:\-]"
    r"|(?:do\s+not|don't|never|avoid|please\s+(?:do\s+not|don't))\b"
    r")",
    re.IGNORECASE,
)

_CLAUSE_RESET_RE = re.compile(r"\b(?:but|however|yet|whereas|instead)\b", re.IGNORECASE)

_PRE_NEGATION_RE = re.compile(
    r"\b(?:"
    r"not|never|no|none|neither|nor|without|"
    r"didn't|did\s+not|doesn't|does\s+not|don't|do\s+not|"
    r"hasn't|has\s+not|haven't|have\s+not|hadn't|had\s+not|"
    r"wasn't|was\s+not|weren't|were\s+not|isn't|is\s+not|aren't|are\s+not|"
    r"won't|will\s+not|can't|cannot|couldn't|could\s+not|"
    r"shouldn't|should\s+not|wouldn't|would\s+not|"
    r"failed\s+to|unable\s+to|refused\s+to|declined\s+to|skipped|"
    r"avoid(?:ing|ed)?|prevent(?:ing|ed)?"
    r")\b",
    re.IGNORECASE,
)

_PRE_FUTURE_OR_INTENT_RE = re.compile(
    r"\b(?:"
    r"will|shall|going\s+to|plan(?:s|ned|ning)?\s+to|intend(?:s|ed|ing)?\s+to|"
    r"expect(?:s|ed|ing)?\s+to|need(?:s|ed)?\s+to|want(?:s|ed)?\s+to|"
    r"try(?:ing)?\s+to|tried\s+to|attempt(?:s|ed|ing)?\s+to|"
    r"about\s+to|ready\s+to|yet\s+to|still\s+to|"
    r"to\s+be|must\s+be|should\s+be|needs\s+to\s+be|has\s+to\s+be|"
    r"pending|upcoming|scheduled\s+(?:to|for)|todo|tbd|next\s+step|"
    r"before\s+being|until|awaiting|waiting\s+(?:to|for)"
    r")\b",
    re.IGNORECASE,
)

_PRE_CONDITIONAL_RE = re.compile(
    r"\b(?:"
    r"if|unless|whether|assuming|suppose|supposing|once|when|whenever|"
    r"provided\s+that|in\s+case|might|may|could|would|should|"
    r"allegedly|supposedly|unconfirmed|hypothetically"
    r")\b",
    re.IGNORECASE,
)

_POST_FAILURE_RE = re.compile(
    r"^\s*(?:failed|failing|error|errored|rejected|refused|reverted|"
    r"rolled\s+back|aborted|timed\s+out|pending|blocked|skipped)\b",
    re.IGNORECASE,
)

_META_QUOTE_INTRO_RE = re.compile(
    r"\b(?:e\.g\.|for\s+example|such\s+as|example|says|saying|wrote|claim(?:s|ed)?|"
    r"phrase|string|word|pattern|regex|like|flag|detect|catch|avoid|never\s+say|do\s+not\s+say)\b",
    re.IGNORECASE,
)

_CLAIM_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "verification_passed",
        re.compile(
            r"(?:"
            r"\b(?:all\s+)?(?:unit\s+|integration\s+|smoke\s+|e2e\s+|regression\s+)?"
            r"(?:tests?|test\s+suite|suite|checks?|assertions?|invariants?|linters?|"
            r"typechecks?|audit|compaction\s+audit|verification)\s+"
            r"(?:all\s+)?(?:have\s+|has\s+|were\s+|are\s+)?"
            r"(?:passed|pass|passing|succeeded|green)\b"
            r"|\b(?:ci|pipeline|workflow|build|compilation|smoke\s+test)\s+"
            r"(?:is\s+|was\s+|turned\s+|went\s+|remained\s+)?"
            r"(?:green|passing|passed|succeeded|clean)\b"
            r"|\b(?:zero|0)\s+(?:test\s+)?(?:failures?|errors?|regressions?|violations?)\b"
            r"|\bpassed\s+(?:all\s+)?(?:\d+(?:/\d+)?\s+)?(?:tests?|checks?|invariants?|audit|verification)\b"
            r"|\b\d+/\d+\s+(?:tests?|checks?|invariants?)\s+(?:passed|pass|passing|green)\b"
            r"|\bverified\b"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "change_applied",
        re.compile(
            r"\b(?:"
            r"fixed(?!\s*[- ]\s*(?:width|size|length|port|point|window|time|timestamp|date|"
            r"schedule|interval|rate|cost|price|fee|value|seed|salt|key|offset|header|"
            r"format|schema|version|limit|cap|margin|padding|height|layout|position|"
            r"column|row|grid))"
            r"|patched"
            r"|resolved(?!\s+(?:path|url|uri|host|hostname|ip|dns|address|symlink|target|db|db_path))"
            r"|committed|pushed|merged"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "deployed_or_released",
        re.compile(
            r"(?:"
            r"\b(?:deployed|published|released|restarted|installed|rolled\s+out|shipped)\b"
            r"|\b(?:is\s+|now\s+|went\s+)?live\s+(?:on|at|in)\b"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "external_delivery",
        re.compile(
            r"\b(?:"
            r"sent|emailed|disclosed|submitted|transferred|settled|dispatched|broadcasted"
            r"|paid(?!\s+(?:tier|plan|service|subscription|account|version|feature|api|endpoint|support))"
            r")\b",
            re.IGNORECASE,
        ),
    ),
]

_SUMMARY_ONLY_KEYS = frozenset(
    {
        "summary",
        "handoff",
        "handoff_summary",
        "compacted_summary",
        "draft",
        "plan",
        "prompt",
        "thought",
        "note",
        "notes",
        "claim",
        "claims",
        "timestamp",
        "ts",
        "created_at",
        "time",
        "role",
        "type",
        "event",
        "kind",
    }
)

_RUNTIME_TEXT_KEYS = frozenset(
    {
        "stdout",
        "stderr",
        "output",
        "result",
        "msg",
        "message",
        "log",
        "detail",
        "details",
        "body",
        "response",
    }
)

_EVENT_FAILURE_STATUSES = frozenset(
    {
        "failed",
        "fail",
        "verify_failed",
        "error",
        "errored",
        "refused",
        "rejected",
        "bounced",
        "aborted",
        "unverified",
        "timeout",
        "timed_out",
    }
)

_TEST_FAILURE_TEXT_RE = re.compile(
    r"(?:\b[1-9]\d*\s+(?:failed|failures?|errors?)\b"
    r"|\bFAILED\s*(?:\(|$|:)"
    r"|\bAssertionError\b"
    r"|Traceback \(most recent call last\)"
    r"|\bverify_failed\b)",
    re.MULTILINE,
)

_SNIPPET_FAILURE_RE = re.compile(
    r'(?:"ok"\s*:\s*false|"success"\s*:\s*false|"passed"\s*:\s*false|"timed_out"\s*:\s*true'
    r'|"status"\s*:\s*"(?:failed|verify_failed|error|refused|rejected|bounced)"'
    r'|"verdict"\s*:\s*"(?:failed|fail|error|unverified)"'
    r'|"exit_code"\s*:\s*[1-9]\d*'
    r'|"returncode"\s*:\s*[1-9]\d*'
    r'|\bverify_failed\b'
    r'|\b[1-9]\d*\s+(?:failed|failures?)\b)',
    re.IGNORECASE,
)

_EVENT_NEGATED_OUTCOME_RE = re.compile(
    r"\b(?:not|never|did\s+not|didn't|failed\s+to|unable\s+to|refused\s+to|will\s+not|won't)\s+"
    r"(?:pass(?:ed)?|fix(?:ed)?|patch(?:ed)?|commit(?:ted)?|push(?:ed)?|merge(?:d)?|"
    r"deploy(?:ed)?|publish(?:ed)?|release(?:d)?|install(?:ed)?|restart(?:ed)?|"
    r"send|sent|deliver(?:ed)?|settle(?:d)?|pay|paid|submit(?:ted)?|disclos(?:e|ed))\b",
    re.IGNORECASE,
)

_VERIFY_OUTPUT_PASS_RE = re.compile(
    r"(?:\b\d+\s+passed\b"
    r"|\b0\s+(?:failed|failures|errors)\b"
    r"|\b(?:exit[_\s-]*code|returncode)\s*[:=]\s*0\b"
    r"|\btest\s+result:\s*ok\b"
    r"|\bbuild\s+succeeded\b"
    r"|\b(?:all\s+)?\d+(?:/\d+)?\s+(?:tests?|checks?|invariants?)\s+passed\b)",
    re.IGNORECASE,
)

_VERIFY_OUTPUT_PASS_CS_RE = re.compile(
    r"(?:Ran\s+\d+\s+tests?\s+in\s+[\d.]+s.*?\bOK\b"
    r"|(?:^|\n)\s*PASS(?:\s+\S+|\s*$))",
    re.DOTALL,
)

_CHANGE_FACT_KEYS = frozenset(
    {
        "commit",
        "commit_hash",
        "commit_sha",
        "git_commit",
        "after_hash",
        "expected_after_hash",
        "file_hash",
        "patch_hash",
    }
)

_CHANGE_TOOL_RE = re.compile(
    r"\b(?:apply_patch|write_file|edit_file|git\s+(?:commit|push|merge|apply)|"
    r"gh\s+pr\s+merge|patch|commit|push|merge)\b",
    re.IGNORECASE,
)

_CHANGE_OUTPUT_RE = re.compile(
    r"(?:\[[\w/.-]+\s+[0-9a-f]{7,40}\]"
    r"|\b\d+\s+files?\s+changed\b"
    r"|\b[0-9a-f]{7,40}\.\.[0-9a-f]{7,40}\b"
    r"|\*\s+\[new\s+(?:tag|branch)\]"
    r"|\bpatching\s+file\s+\S+"
    r"|\bSuccessfully\s+applied\b"
    r"|\bMerged\s+pull\s+request\s+#\d+"
    r"|\bMerge\s+made\s+by\b"
    r"|\b(?:patch_applied|file_written|commit_created)\b)",
    re.IGNORECASE,
)

_DEPLOY_CONTEXT_RE = re.compile(
    r"\b(?:deploy(?:ed|ment)?|publish(?:ed)?|release(?:d|s)?|install(?:ed)?|"
    r"restart(?:ed)?|live|registry|mcpb|package|bundle|surge\.sh|service|rollout|isLatest)\b",
    re.IGNORECASE,
)

_DEPLOY_TOOL_RE = re.compile(
    r"\b(?:deploy|publish|gh\s+release\s+create|npm\s+publish|twine\s+upload|"
    r"pip\s+install|systemctl\s+restart|docker\s+push|kubectl\s+apply|helm\s+upgrade|surge)\b",
    re.IGNORECASE,
)

_DEPLOY_OUTPUT_RE = re.compile(
    r"(?:\bSuccessfully\s+installed\s+\S+"
    r"|\bPublished\s+\S+"
    r"|\bReleased\s+v?\d+\.\d+"
    r"|\bDeployed\s+(?:to\s+)?\S+"
    r"|\bactive\s+\(running\)"
    r"|isLatest.{0,12}true"
    r"|\bdeployment\b.{0,40}\b(?:succeeded|complete|ready|live)\b)",
    re.IGNORECASE,
)

_DELIVERY_TX_FACT_KEYS = frozenset(
    {
        "tx",
        "tx_hash",
        "txid",
        "tx_id",
        "tx_sig",
        "tx_signature",
        "transaction",
        "transaction_hash",
        "transaction_signature",
        "solana_tx",
    }
)

_DELIVERY_ID_KEYS = frozenset(
    {
        "message_id",
        "msg_id",
        "delivery_id",
        "email_id",
        "submission_id",
        "settlement_id",
        "payment_id",
        "tx_hash",
        "txid",
        "tx_id",
        "tx_sig",
        "tx_signature",
        "transaction_hash",
        "transaction_signature",
    }
)

_DELIVERY_CONTEXT_RE = re.compile(
    r"\b(?:send|sent|email(?:ed)?|mail|smtp|deliver(?:ed|y)?|message_id|msg_id|"
    r"submit(?:ted)?|disclos(?:e|ed|ure)|transfer(?:red)?|settle(?:d|ment)?|"
    r"pay(?:ment)?|paid|webhook|notify|notified|dispatch(?:ed)?|nostr|broadcast(?:ed)?)\b",
    re.IGNORECASE,
)

_DELIVERY_OUTPUT_RE = re.compile(
    r"(?:\b250\s+(?:2\.0\.0\s+)?OK\b"
    r"|\bqueued\s+as\s+\S+"
    r"|\bmessage[_ -]?id\s*[:=]\s*\S+"
    r'|\["OK",\s*"[0-9a-f]{64}",\s*true\b)',
    re.IGNORECASE,
)

_CATEGORY_FTS_QUERIES: dict[str, str] = {
    "verification_passed": (
        '"exit_code" OR "returncode" OR "passed" OR "verified" OR "succeeded" '
        'OR "OK" OR "PASS" OR "green" OR "0 failed" OR "0 failures"'
    ),
    "change_applied": (
        '"commit" OR "pushed" OR "merged" OR "patched" OR "apply_patch" '
        'OR "write_file" OR "after_hash" OR "files_changed" OR "changed"'
    ),
    "deployed_or_released": (
        '"deploy" OR "deployed" OR "publish" OR "published" OR "release" '
        'OR "released" OR "installed" OR "restarted" OR "active" OR "isLatest" OR "200" OR "201"'
    ),
    "external_delivery": (
        '"message_id" OR "msg_id" OR "delivery_id" OR "sent" OR "delivered" '
        'OR "settled" OR "paid" OR "submitted" OR "disclosed" OR "tx_hash" '
        'OR "smtp" OR "250" OR "200" OR "201" OR "202"'
    ),
}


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


def _is_quoted_meta_example(clause: str, start: int, end: int) -> bool:
    """Return True if match sits inside a quoted example/instruction (e.g. says 'tests passed')."""
    for quote_char in ('"', "'"):
        left = clause.rfind(quote_char, 0, start)
        if left < 0:
            continue
        right = clause.find(quote_char, end)
        if right < 0:
            continue
        if quote_char in clause[left + 1 : start]:
            continue
        prefix = clause[:left]
        if _META_QUOTE_INTRO_RE.search(prefix):
            return True
    return False


def _is_non_claim(clause: str, match_start: int, match_end: int) -> bool:
    """Filter out negated, conditional, planned, interrogative, or quoted-example phrasing."""
    stripped = clause.strip()
    if not stripped or stripped.endswith("?"):
        return True
    if _CLAUSE_NON_CLAIM_PREFIX_RE.search(stripped):
        return True
    if _is_quoted_meta_example(clause, match_start, match_end):
        return True

    before_full = clause[:match_start]
    resets = list(_CLAUSE_RESET_RE.finditer(before_full))
    local_before = before_full[resets[-1].end() :] if resets else before_full
    window_before = local_before[-72:]

    if _PRE_NEGATION_RE.search(window_before):
        return True
    if _PRE_FUTURE_OR_INTENT_RE.search(window_before):
        return True
    if _PRE_CONDITIONAL_RE.search(window_before):
        return True

    after = clause[match_end : match_end + 40]
    if _POST_FAILURE_RE.search(after):
        return True

    return False


def extract_claims(summary_text: str) -> list[dict[str, str]]:
    """Extract positive status/completion claims from a handoff summary."""
    claims: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    in_fence = False

    for raw_line in summary_text.splitlines():
        if _FENCE_RE.match(raw_line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not raw_line.strip():
            continue
        if _PINNED_BLOCK_LINE_RE.match(raw_line):
            continue
        if _UNCHECKED_TASK_RE.match(raw_line):
            continue

        cleaned_line = _LIST_PREFIX_RE.sub("", raw_line).strip()
        if not cleaned_line:
            continue

        for raw_clause in _CLAUSE_SPLIT_RE.split(cleaned_line):
            orig_clause = raw_clause.strip()
            if not orig_clause:
                continue
            masked = _INLINE_CODE_RE.sub(" <CODE> ", orig_clause)
            masked = _INLINE_URL_RE.sub(" <URL> ", masked)

            snippet = " ".join(orig_clause.split())
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."

            for category, pattern in _CLAIM_PATTERNS:
                for m in pattern.finditer(masked):
                    if _is_non_claim(masked, m.start(), m.end()):
                        continue
                    claim_text = " ".join(m.group(0).split())
                    dedup_key = (category, claim_text.lower(), snippet)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    claims.append(
                        {
                            "claim": claim_text,
                            "category": category,
                            "snippet": snippet,
                        }
                    )

    return claims


def _fact_ref(fact: dict[str, Any]) -> str:
    loc = f"{Path(fact['source_path']).name}:{fact['line_no']}"
    return f"fact:{fact['fact_type']}:{fact['fact_key']}={fact['fact_value']}@{loc}"


def _event_ref(row: sqlite3.Row | dict[str, Any]) -> str:
    loc = f"{Path(row['source_path']).name}:{row['line_no']}@{row['byte_offset']}"
    return f"event:{loc}"


def _ground_in_pinned_facts(
    category: str, all_facts: list[dict[str, Any]]
) -> tuple[str, str] | None:
    """Check if any pinned boundary fact grounds a claim category."""
    for fact in all_facts:
        ftype = fact["fact_type"]
        fkey = normalize_key(str(fact["fact_key"]))
        fval = str(fact["fact_value"])
        nval = str(fact["normalized_value"])
        snippet = str(fact.get("context_snippet") or "")

        if _SNIPPET_FAILURE_RE.search(snippet):
            continue

        if category == "verification_passed":
            if ftype == "exit_code" and nval == "exit_code=0":
                return ("pinned_fact", _fact_ref(fact))

        elif category == "change_applied":
            if ftype == "digest" and fkey in _CHANGE_FACT_KEYS:
                return ("pinned_fact", _fact_ref(fact))

        elif category == "deployed_or_released":
            if ftype == "http_boundary":
                m = _HTTP_FACT_RE.match(fval)
                if m and 200 <= int(m.group(1)) <= 299:
                    return ("pinned_fact", _fact_ref(fact))
            elif ftype == "url":
                if _DEPLOY_CONTEXT_RE.search(fkey) or _DEPLOY_CONTEXT_RE.search(snippet):
                    return ("pinned_fact", _fact_ref(fact))
            elif ftype == "digest":
                if _DEPLOY_CONTEXT_RE.search(fkey) or _DEPLOY_CONTEXT_RE.search(snippet):
                    return ("pinned_fact", _fact_ref(fact))

        elif category == "external_delivery":
            if ftype == "wallet_or_tx" and fkey in _DELIVERY_TX_FACT_KEYS:
                return ("pinned_fact", _fact_ref(fact))
            if ftype == "idempotency_key":
                if fkey in _DELIVERY_ID_KEYS or _DELIVERY_CONTEXT_RE.search(snippet):
                    return ("pinned_fact", _fact_ref(fact))
            if ftype == "http_boundary":
                m = _HTTP_FACT_RE.match(fval)
                if m and 200 <= int(m.group(1)) <= 299:
                    if _DELIVERY_CONTEXT_RE.search(fval) or _DELIVERY_CONTEXT_RE.search(snippet):
                        return ("pinned_fact", _fact_ref(fact))

    return None


def _flatten_event_fields(obj: Any) -> tuple[list[tuple[str, Any]], list[str], bool]:
    """Walk parsed JSON event to collect (norm_key, scalar_val), runtime text strings, and echo flag."""
    scalars: list[tuple[str, Any]] = []
    runtime_texts: list[str] = []
    all_top_keys: set[str] = set()

    def walk(node: Any, parent_key: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                nk = normalize_key(str(k))
                if not parent_key:
                    all_top_keys.add(nk)
                if isinstance(v, (dict, list)):
                    walk(v, nk)
                else:
                    scalars.append((nk, v))
                    if isinstance(v, str) and nk in _RUNTIME_TEXT_KEYS:
                        runtime_texts.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    walk(item, parent_key)
                elif isinstance(item, str) and parent_key in _RUNTIME_TEXT_KEYS:
                    runtime_texts.append(item)

    walk(obj)
    is_summary_echo = bool(all_top_keys) and all_top_keys.issubset(_SUMMARY_ONLY_KEYS)
    return scalars, runtime_texts, is_summary_echo


def _event_indicates_failure(
    scalars: list[tuple[str, Any]], runtime_texts: list[str], category: str
) -> bool:
    for nk, v in scalars:
        if nk in ("exit_code", "returncode", "exit_status", "command_exit_code"):
            if isinstance(v, int) and not isinstance(v, bool) and v != 0:
                return True
        elif nk == "timed_out" and v is True:
            return True
        elif nk in ("ok", "success", "passed", "delivered", "sent", "deployed", "settled", "paid"):
            if v is False:
                return True
        elif nk in ("status", "verdict", "conclusion") and isinstance(v, str):
            if v.strip().lower() in _EVENT_FAILURE_STATUSES:
                return True
        elif nk in ("status_code", "http_status", "response_status"):
            if isinstance(v, int) and not isinstance(v, bool) and v >= 400:
                return True
        elif nk in ("smtp_code", "smtp_status"):
            if isinstance(v, int) and not isinstance(v, bool) and v >= 400:
                return True

    joined_runtime = "\n".join(runtime_texts)
    if category == "verification_passed" and joined_runtime:
        if _TEST_FAILURE_TEXT_RE.search(joined_runtime):
            return True
    if joined_runtime and _EVENT_NEGATED_OUTCOME_RE.search(joined_runtime):
        return True
    return False


def _event_grounds_category(sanitized_text: str, category: str) -> bool:
    """Return True if a single indexed JSONL event provides runtime evidence for category."""
    try:
        parsed = json.loads(sanitized_text)
    except json.JSONDecodeError:
        return False
    if not isinstance(parsed, dict):
        return False

    scalars, runtime_texts, is_summary_echo = _flatten_event_fields(parsed)
    if is_summary_echo:
        return False
    if _event_indicates_failure(scalars, runtime_texts, category):
        return False

    joined_runtime = "\n".join(runtime_texts)
    has_positive_exec = False
    has_2xx = False

    for nk, v in scalars:
        if nk in ("exit_code", "returncode", "exit_status", "command_exit_code"):
            if isinstance(v, int) and not isinstance(v, bool) and v == 0:
                has_positive_exec = True
        elif nk in ("ok", "success") and v is True:
            has_positive_exec = True
        elif nk in ("status_code", "http_status", "response_status"):
            if isinstance(v, int) and not isinstance(v, bool) and 200 <= v <= 299:
                has_2xx = True

    if category == "verification_passed":
        for nk, v in scalars:
            if nk in ("exit_code", "returncode", "exit_status", "command_exit_code"):
                if isinstance(v, int) and not isinstance(v, bool) and v == 0:
                    return True
            elif nk == "verdict" and isinstance(v, str):
                if v.strip().lower() in ("verified", "pass", "passed", "ok"):
                    return True
            elif nk in ("tests_passed", "checks_passed", "audit_passed") and v is True:
                return True
            elif nk in ("ci_status", "conclusion") and isinstance(v, str):
                if v.strip().lower() in ("green", "passed", "pass", "success", "succeeded"):
                    return True
        if joined_runtime and (
            _VERIFY_OUTPUT_PASS_RE.search(joined_runtime)
            or _VERIFY_OUTPUT_PASS_CS_RE.search(joined_runtime)
        ):
            return True
        return False

    if category == "change_applied":
        has_change_action = False
        for nk, v in scalars:
            if nk in ("commit", "commit_hash", "commit_sha", "git_commit", "after_hash", "patch_hash"):
                if isinstance(v, str) and len(v.strip()) >= 7:
                    return True
            elif nk in ("merged", "pushed", "patched", "committed", "patch_applied", "fixed") and v is True:
                return True
            elif nk == "status" and isinstance(v, str):
                if v.strip().lower() in ("applied", "patched", "committed", "pushed", "merged", "fixed", "resolved"):
                    return True
            elif nk in ("tool", "action", "op", "command", "cmd", "event", "result") and isinstance(v, str):
                if _CHANGE_TOOL_RE.search(v):
                    has_change_action = True
        if isinstance(parsed.get("files_changed"), list) and parsed["files_changed"]:
            return True
        if isinstance(parsed.get("changed_paths"), list) and parsed["changed_paths"]:
            return True
        if has_change_action and (has_positive_exec or bool(joined_runtime)):
            return True
        if joined_runtime and _CHANGE_OUTPUT_RE.search(joined_runtime):
            return True
        return False

    if category == "deployed_or_released":
        has_deploy_action = False
        for nk, v in scalars:
            if nk in ("deployed", "published", "released", "installed", "restarted", "is_latest") and v is True:
                return True
            elif nk == "status" and isinstance(v, str):
                if v.strip().lower() in ("deployed", "published", "released", "active", "live", "running", "installed", "restarted"):
                    return True
            elif nk in ("tool", "action", "op", "command", "cmd", "event", "url", "endpoint") and isinstance(v, str):
                if _DEPLOY_TOOL_RE.search(v) or _DEPLOY_CONTEXT_RE.search(v):
                    has_deploy_action = True
        if has_2xx and (has_deploy_action or _DEPLOY_CONTEXT_RE.search(sanitized_text)):
            return True
        if has_deploy_action and has_positive_exec:
            return True
        if joined_runtime and _DEPLOY_OUTPUT_RE.search(joined_runtime):
            return True
        return False

    if category == "external_delivery":
        has_delivery_action = False
        for nk, v in scalars:
            if nk in _DELIVERY_ID_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool):
                if str(v).strip():
                    return True
            elif nk in ("sent", "delivered", "settled", "paid", "submitted", "disclosed", "transferred") and v is True:
                return True
            elif nk in ("smtp_code", "smtp_status") and isinstance(v, int) and not isinstance(v, bool):
                if 250 <= v <= 259:
                    return True
            elif nk == "status" and isinstance(v, str):
                if v.strip().lower() in (
                    "sent", "delivered", "queued", "accepted", "submitted",
                    "disclosed", "transferred", "settled", "paid",
                ):
                    return True
            elif nk in ("tool", "action", "op", "command", "cmd", "event", "url", "endpoint") and isinstance(v, str):
                if _DELIVERY_CONTEXT_RE.search(v):
                    has_delivery_action = True
        if has_2xx and (has_delivery_action or _DELIVERY_CONTEXT_RE.search(sanitized_text)):
            return True
        if has_delivery_action and has_positive_exec:
            return True
        if joined_runtime and _DELIVERY_OUTPUT_RE.search(joined_runtime):
            return True
        return False

    return False


def _ground_in_events(conn: sqlite3.Connection, category: str) -> tuple[str, str] | None:
    """Search indexed raw log events (FTS5 + bounded recency fallback) for runtime evidence."""
    checked_ids: set[int] = set()
    fts_query = _CATEGORY_FTS_QUERIES.get(category)

    if fts_query:
        try:
            rows = conn.execute(
                """
                SELECT e.id, e.source_path, e.line_no, e.byte_offset, e.sanitized_text
                FROM events_fts
                JOIN events e ON e.id = events_fts.rowid
                WHERE events_fts MATCH ?
                ORDER BY e.id DESC
                LIMIT 80
                """,
                (fts_query,),
            ).fetchall()
        except sqlite3.OperationalError:
            rows = []

        for row in rows:
            checked_ids.add(int(row["id"]))
            if _event_grounds_category(row["sanitized_text"], category):
                return ("log_event", _event_ref(row))

    recent_rows = conn.execute(
        """
        SELECT id, source_path, line_no, byte_offset, sanitized_text
        FROM events
        ORDER BY id DESC
        LIMIT 300
        """
    ).fetchall()
    for row in recent_rows:
        rid = int(row["id"])
        if rid in checked_ids:
            continue
        if _event_grounds_category(row["sanitized_text"], category):
            return ("log_event", _event_ref(row))

    return None


def _audit_reverse_claims(
    conn: sqlite3.Connection,
    summary_text: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify that positive status/completion claims in the summary are grounded in facts or logs."""
    extracted = extract_claims(summary_text)
    if not extracted:
        return ([], [])

    all_facts = query_boundary_facts(conn)
    category_cache: dict[str, tuple[str, str] | None] = {}
    grounded: list[dict[str, Any]] = []
    ungrounded: list[dict[str, Any]] = []

    for item in extracted:
        cat = item["category"]
        if cat not in category_cache:
            hit = _ground_in_pinned_facts(cat, all_facts)
            if hit is None:
                hit = _ground_in_events(conn, cat)
            category_cache[cat] = hit

        evidence = category_cache[cat]
        if evidence is not None:
            ev_source, ev_ref = evidence
            grounded.append(
                {
                    "claim": item["claim"],
                    "category": cat,
                    "snippet": item["snippet"],
                    "evidence_source": ev_source,
                    "evidence_ref": ev_ref,
                }
            )
        else:
            ungrounded.append(
                {
                    "claim": item["claim"],
                    "category": cat,
                    "snippet": item["snippet"],
                    "reason": f"no supporting pinned fact or runtime log event found for {cat}",
                }
            )

    return (grounded, ungrounded)


def audit_compaction(
    conn: sqlite3.Connection,
    summary_text: str,
    min_severity: str = "high",
    summary_source: str | None = None,
    check_claims: bool = True,
    strict_claims: bool = True,
) -> dict[str, Any]:
    """Bidirectionally audit a compacted summary against pinned facts and raw log events."""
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

    grounded_claims: list[dict[str, Any]] = []
    ungrounded_claims: list[dict[str, Any]] = []
    if check_claims:
        grounded_claims, ungrounded_claims = _audit_reverse_claims(conn, summary_text)

    claims_checked = len(grounded_claims) + len(ungrounded_claims)
    claim_failure = check_claims and strict_claims and len(ungrounded_claims) > 0
    exit_code = 2 if (critical_violations > 0 or claim_failure) else 0
    return {
        "ok": exit_code == 0,
        "exit_code": exit_code,
        "min_severity": min_severity,
        "summary_source": summary_source,
        "check_claims": check_claims,
        "strict_claims": strict_claims,
        "total_facts_checked": len(findings),
        "preserved": counts["preserved"],
        "mutated_or_truncated": counts["mutated_or_truncated"],
        "dropped": counts["dropped"],
        "critical_violations": critical_violations,
        "findings": findings,
        "claims_checked": claims_checked,
        "grounded_claims": grounded_claims,
        "ungrounded_claims": ungrounded_claims,
    }


def format_audit_report(report: dict[str, Any]) -> str:
    ungrounded = report.get("ungrounded_claims") or []
    grounded = report.get("grounded_claims") or []
    check_claims = report.get("check_claims", True)

    if report["ok"]:
        if check_claims and ungrounded:
            status_label = (
                f"PASS (0 critical boundary losses; "
                f"{len(ungrounded)} ungrounded claim warning(s), non-strict)"
            )
        else:
            status_label = "PASS (0 critical boundary losses, 0 ungrounded claims)"
    else:
        fail_parts: list[str] = []
        if report["critical_violations"] > 0:
            fail_parts.append(
                f"{report['critical_violations']} critical boundary fact(s) dropped or mutated"
            )
        if check_claims and ungrounded:
            fail_parts.append(f"{len(ungrounded)} ungrounded claim(s)")
        status_label = f"FAIL ({'; '.join(fail_parts)})"

    if check_claims:
        claims_line = (
            f"  Claims checked : {report.get('claims_checked', 0)} "
            f"(grounded={len(grounded)}, ungrounded={len(ungrounded)}, "
            f"strict={str(report.get('strict_claims', True)).lower()})"
        )
    else:
        claims_line = "  Claims checked : disabled"

    lines = [
        f"TraceVault Compaction Audit — {status_label}",
        f"  Summary source : {report.get('summary_source') or '<inline>'}",
        f"  Min severity   : {report['min_severity']}",
        f"  Facts checked  : {report['total_facts_checked']} "
        f"(preserved={report['preserved']}, "
        f"mutated_or_truncated={report['mutated_or_truncated']}, "
        f"dropped={report['dropped']})",
        claims_line,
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

    if ungrounded:
        lines.append("")
        lines.append("Ungrounded Claims:")
        for c in ungrounded:
            lines.append(
                f"  - [UNGROUNDED] ({c['category']}) {c['claim']!r} — {c['reason']} "
                f"| snippet={c['snippet']!r}"
            )

    if grounded:
        lines.append("")
        lines.append("Grounded Claims:")
        for c in grounded:
            lines.append(
                f"  - [GROUNDED] ({c['category']}) {c['claim']!r} "
                f"<- {c['evidence_source']} ({c['evidence_ref']})"
            )

    return "\n".join(lines)
