"""Secret Redaction Guard and High-Precision Boundary Fact Extractors."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SEVERITY_RANK: dict[str, int] = {
    "critical": 3,
    "high": 2,
    "info": 1,
}

# Token-count metric keys that hold integers, not credential tokens.
_SAFE_TOKEN_COUNT_KEYS = frozenset(
    {
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "input_tokens",
        "output_tokens",
        "cached_tokens",
        "reasoning_tokens",
        "max_tokens",
        "max_output_tokens",
        "max_completion_tokens",
        "token_count",
        "tokens_used",
    }
)

_SECRET_KEY_RE = re.compile(
    r"(?:secret|password|passwd|private_?key|privkey|ns"
    r"ec|api_?key|authorization|cookie|seed|mnemonic|(?<![a-z0-9])token(?![a-z0-9]))",
    re.IGNORECASE,
)

# Inline credential patterns inside arbitrary text values.
_INLINE_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bns" r"ec1[02-9ac-hj-np-z]{20,}\b", re.IGNORECASE), REDACTED),
    (re.compile(r"\b(?:gh" r"p|gh" r"o|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    (re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"), REDACTED),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1" + REDACTED),
    (re.compile(r"((?:https?|wss)://)[^/\s:@\"']+:[^/\s@\"']+@"), r"\1" + REDACTED + "@"),
]

_RAW_JSON_SECRET_RE = re.compile(
    r'("(?P<key>[^"]*?(?:secret|password|passwd|private[_-]?key|privkey|ns'
    r'ec|api[_-]?key|authorization|cookie|seed|mnemonic|token)[^"]*)"\s*:\s*)"(?:\\.|[^"\\])*"',
    re.IGNORECASE,
)

# Boundary fact patterns
_IDEMPOTENCY_KEYS = frozenset(
    {
        "idempotency_key",
        "x_idempotency_key",
        "amendment_key",
        "creation_key",
        "correlation_id",
        "request_id",
        "x_request_id",
        "nonce",
    }
)

_DIGEST_KEYS = frozenset(
    {
        "sha256",
        "blake3",
        "retained_blake3",
        "before_hash",
        "after_hash",
        "content_hash",
        "expected_before_hash",
        "expected_after_hash",
        "file_hash",
        "artifact_hash",
        "digest",
        "commit",
        "commit_hash",
        "commit_sha",
        "git_commit",
        "euc",
    }
)

_WALLET_OR_TX_KEYS = frozenset(
    {
        "wallet",
        "wallet_address",
        "tx",
        "tx_hash",
        "txid",
        "tx_id",
        "tx_sig",
        "tx_signature",
        "transaction",
        "transaction_hash",
        "transaction_signature",
        "address",
        "payer",
        "payee",
        "recipient",
        "sender",
        "signer",
        "fee_payer",
        "mint",
        "signature",
        "solana_address",
        "solana_tx",
    }
)

_HEX40_EXACT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX64_EXACT_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PREFIXED_DIGEST_RE = re.compile(r"\b(?:sha256|blake3):([0-9a-fA-F]{64})\b", re.IGNORECASE)
_EVM_TX_RE = re.compile(r"\b0x[0-9a-fA-F]{64}\b")
_EVM_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b(?![0-9a-fA-F])")
_NOSTR_PUB_RE = re.compile(r"\b(?:npub1|note1)[02-9ac-hj-np-z]{20,90}\b", re.IGNORECASE)
_SOLANA_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_SOLANA_SIG_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{64,90}$")
_URL_RE = re.compile(r"\b(?:https?|wss)://[^\s\"'<>)\]},]+")

_HTTP_STATUS_KEYS = ("status_code", "http_status", "response_status", "status")
_HTTP_URL_KEYS = ("url", "uri", "endpoint", "request_url", "href")
_HTTP_BYTES_KEYS = (
    "content_length",
    "retained_bytes",
    "body_bytes",
    "response_bytes",
    "bytes_received",
)
_FAILURE_STATUS_VALUES = frozenset({"failed", "verify_failed", "error", "refused"})
_TIMESTAMP_KEYS = (
    "timestamp",
    "ts",
    "created_at",
    "time",
    "datetime",
    "logged_at",
    "event_time",
    "@timestamp",
)


@dataclass(frozen=True)
class BoundaryFact:
    fact_type: str
    fact_key: str
    fact_value: str
    normalized_value: str
    severity: str
    context_snippet: str


def normalize_key(key: str) -> str:
    """Convert camelCase / kebab-case JSON keys to lowercase snake_case."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    s = re.sub(r"[-\s./]+", "_", s)
    return s.lower().strip("_")


def is_secret_key(key: str, value: Any = None) -> bool:
    norm = normalize_key(key)
    if norm in _SAFE_TOKEN_COUNT_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
        return False
    return bool(_SECRET_KEY_RE.search(norm))


_INLINE_GUARD_TOKENS = (
    "ns" + "ec1",
    "NS" + "EC1",
    "gh" + "p_",
    "gh" + "o_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "Bearer",
    "bearer",
    "BEARER",
    "://",
)


def redact_string(text: str) -> str:
    if not any(tok in text for tok in _INLINE_GUARD_TOKENS):
        return text
    out = text
    for pattern, repl in _INLINE_SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_raw_text(raw: str) -> str:
    """Scrub secrets from malformed/unparsed raw text lines."""
    out = _RAW_JSON_SECRET_RE.sub(r'\1"[REDACTED]"', raw)
    return redact_string(out)


def sanitize_json_value(obj: Any) -> Any:
    """Recursively redact secret keys and inline secret tokens from parsed JSON."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if is_secret_key(key_str, v):
                cleaned[key_str] = REDACTED
            else:
                cleaned[key_str] = sanitize_json_value(v)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_json_value(item) for item in obj]
    if isinstance(obj, str):
        return redact_string(obj)
    return obj


def extract_timestamp(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for k in _TIMESTAMP_KEYS:
        if k in obj and obj[k] is not None and not isinstance(obj[k], (dict, list, bool)):
            val = str(obj[k]).strip()
            if val and val != REDACTED:
                return val
    return None


def _clean_url(raw_url: str) -> str:
    url = raw_url.rstrip(".,;:!?'\"]>")
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    return url


def _normalize_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        netloc = parts.netloc.lower()
        return urlunsplit((scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        return url


def _make_snippet(sanitized_line: str, needle: str, max_len: int = 160) -> str:
    compact = " ".join(sanitized_line.split())
    if len(compact) <= max_len:
        return compact
    idx = compact.lower().find(needle.lower())
    if idx < 0:
        return compact[: max_len - 3] + "..."
    half = max(20, (max_len - len(needle)) // 2)
    start = max(0, idx - half)
    end = min(len(compact), idx + len(needle) + half)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(compact) else ""
    return f"{prefix}{compact[start:end]}{suffix}"


def _parse_http_status(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if 100 <= val <= 599 else None
    if isinstance(val, str):
        s = val.strip()
        if s.upper().startswith("HTTP "):
            s = s[5:].strip().split()[0]
        if s.isdigit():
            code = int(s)
            return code if 100 <= code <= 599 else None
    return None


def _parse_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def _lookup_dict_ci(d: dict[str, Any], candidates: tuple[str, ...]) -> tuple[str | None, Any]:
    norm_map = {normalize_key(str(k)): (str(k), v) for k, v in d.items()}
    for cand in candidates:
        if cand in norm_map:
            return norm_map[cand]
    return None, None


def extract_boundary_facts(sanitized_obj: Any, sanitized_line: str) -> list[BoundaryFact]:
    """Extract high-precision, deduplicated Boundary Facts from a sanitized JSON record."""
    facts: list[BoundaryFact] = []
    seen: set[tuple[str, str, str]] = set()

    def add_fact(
        fact_type: str,
        fact_key: str,
        fact_value: str,
        normalized_value: str,
        severity: str,
        needle: str | None = None,
    ) -> None:
        if not fact_value or REDACTED in fact_value:
            return
        dedup_key = (fact_type, fact_key, normalized_value)
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        snippet = _make_snippet(sanitized_line, needle or fact_value)
        facts.append(
            BoundaryFact(
                fact_type=fact_type,
                fact_key=fact_key,
                fact_value=fact_value,
                normalized_value=normalized_value,
                severity=severity,
                context_snippet=snippet,
            )
        )

    def walk(node: Any, path_key: str = "") -> None:
        if isinstance(node, dict):
            # 1. Check dict-level HTTP boundary: status/status_code paired with url or byte length
            _, raw_status = _lookup_dict_ci(node, _HTTP_STATUS_KEYS)
            http_code = _parse_http_status(raw_status)
            if http_code is not None:
                _, raw_url = _lookup_dict_ci(node, _HTTP_URL_KEYS)
                _, raw_bytes = _lookup_dict_ci(node, _HTTP_BYTES_KEYS)
                if raw_bytes is None and isinstance(node.get("headers"), dict):
                    _, raw_bytes = _lookup_dict_ci(node["headers"], ("content_length",))
                url_str = (
                    _clean_url(raw_url.strip())
                    if isinstance(raw_url, str)
                    and raw_url.strip()
                    and raw_url.strip() != REDACTED
                    else None
                )
                byte_len = _parse_nonneg_int(raw_bytes)
                if url_str is not None or byte_len is not None:
                    parts = [f"HTTP {http_code}"]
                    norm_parts = [f"http {http_code}"]
                    if url_str:
                        parts.append(url_str)
                        norm_parts.append(_normalize_url(url_str))
                    if byte_len is not None:
                        parts.append(f"(bytes={byte_len})")
                        norm_parts.append(f"(bytes={byte_len})")
                    fval = " ".join(parts)
                    nval = " ".join(norm_parts)
                    add_fact(
                        "http_boundary",
                        path_key or "http_response",
                        fval,
                        nval,
                        "high",
                        needle=url_str or str(http_code),
                    )

            # 2. Traverse children
            dict_has_failure = False
            for _k, _v in node.items():
                _nk = normalize_key(str(_k))
                if _nk in ("exit_code", "returncode", "exit_status", "command_exit_code"):
                    if isinstance(_v, int) and not isinstance(_v, bool) and _v != 0:
                        dict_has_failure = True
                elif _nk == "timed_out" and _v is True:
                    dict_has_failure = True
                elif _nk in ("ok", "success", "passed") and _v is False:
                    dict_has_failure = True
                elif _nk in ("status", "verdict") and isinstance(_v, str):
                    if _v.strip().lower() in _FAILURE_STATUS_VALUES:
                        dict_has_failure = True

            for k, v in node.items():
                k_str = str(k)
                norm_k = normalize_key(k_str)
                if v == REDACTED or is_secret_key(k_str, v):
                    continue

                # Exit code / failure boundary checks on scalar fields
                if norm_k in ("exit_code", "returncode", "exit_status"):
                    if isinstance(v, int) and not isinstance(v, bool):
                        if v != 0:
                            add_fact(
                                "exit_code",
                                norm_k,
                                f"{norm_k}={v}",
                                f"exit_code={v}",
                                "high",
                                needle=str(v),
                            )
                        elif not dict_has_failure:
                            add_fact(
                                "exit_code",
                                norm_k,
                                f"{norm_k}=0",
                                "exit_code=0",
                                "info",
                                needle=f"{k_str}",
                            )
                elif norm_k == "timed_out" and v is True:
                    add_fact(
                        "exit_code",
                        "timed_out",
                        "timed_out=true",
                        "timed_out=true",
                        "high",
                        needle="timed_out",
                    )
                elif norm_k == "status" and isinstance(v, str):
                    sv = v.strip()
                    if sv.lower() in _FAILURE_STATUS_VALUES:
                        add_fact(
                            "exit_code",
                            "status",
                            f"status={sv}",
                            f"status={sv.lower()}",
                            "high",
                            needle=sv,
                        )
                elif norm_k == "ok" and v is False:
                    add_fact(
                        "exit_code",
                        "ok",
                        "ok=false",
                        "ok=false",
                        "high",
                        needle="ok",
                    )

                # Idempotency / correlation / nonce keys
                if norm_k in _IDEMPOTENCY_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool):
                    sval = str(v).strip()
                    if sval and sval.lower() not in ("null", "none", "n/a", "0", "") and sval != REDACTED:
                        add_fact(
                            "idempotency_key",
                            norm_k,
                            sval,
                            sval,
                            "critical",
                            needle=sval,
                        )

                # Inspect string scalars for digests, wallets/txs, and URLs
                if isinstance(v, str):
                    _extract_from_string_field(v, norm_k, add_fact)
                elif isinstance(v, (dict, list)):
                    walk(v, norm_k)

        elif isinstance(node, list):
            for item in node:
                if isinstance(item, str):
                    _extract_from_string_field(item, path_key, add_fact)
                elif isinstance(item, (dict, list)):
                    walk(item, path_key)
        elif isinstance(node, str):
            _extract_from_string_field(node, path_key, add_fact)

    walk(sanitized_obj)
    return facts


def _extract_from_string_field(val: str, norm_key: str, add_fact: Any) -> None:
    s = val.strip()
    if not s or s == REDACTED:
        return

    # 1. Prefixed sha256:/blake3: digests anywhere
    for m in _PREFIXED_DIGEST_RE.finditer(s):
        full_tok = m.group(0)
        hex_part = m.group(1).lower()
        add_fact("digest", norm_key or "digest", full_tok, hex_part, "critical", needle=full_tok)

    # 2. Explicit digest/commit fields (40-hex or 64-hex, optional 0x if in digest field)
    if norm_key in _DIGEST_KEYS:
        candidate = s[2:] if s.lower().startswith("0x") and len(s) in (42, 66) else s
        if _HEX64_EXACT_RE.match(candidate) or _HEX40_EXACT_RE.match(candidate):
            add_fact("digest", norm_key, s, candidate.lower(), "critical", needle=s)
            return

    # 3. EVM tx hashes (0x + 64 hex) and EVM addresses (0x + 40 hex)
    for m in _EVM_TX_RE.finditer(s):
        tok = m.group(0)
        add_fact("wallet_or_tx", norm_key or "evm_tx", tok, tok.lower(), "critical", needle=tok)

    for m in _EVM_ADDR_RE.finditer(s):
        tok = m.group(0)
        add_fact("wallet_or_tx", norm_key or "evm_address", tok, tok.lower(), "critical", needle=tok)

    # 4. Nostr public identifiers (npub1... / note1...)
    for m in _NOSTR_PUB_RE.finditer(s):
        tok = m.group(0)
        add_fact("wallet_or_tx", norm_key or "nostr_ref", tok, tok.lower(), "critical", needle=tok)

    # 5. Solana base58 addresses / tx signatures (scoped to wallet/tx/address/payer/signature keys)
    if norm_key in _WALLET_OR_TX_KEYS and not s.lower().startswith(("0x", "npub1", "note1", "http")):
        is_pure_hex = bool(_HEX64_EXACT_RE.match(s) or _HEX40_EXACT_RE.match(s))
        if (_SOLANA_ADDR_RE.match(s) or _SOLANA_SIG_RE.match(s)) and (
            not is_pure_hex or "solana" in norm_key
        ):
            add_fact("wallet_or_tx", norm_key, s, s, "critical", needle=s)
            return

    # 6. Bare 64-hex SHA-256 / BLAKE3 digests in non-tx fields
    if _HEX64_EXACT_RE.match(s) and norm_key not in ("tx_hash", "txid", "transaction_hash", "signature"):
        add_fact("digest", norm_key or "sha256_or_blake3", s, s.lower(), "critical", needle=s)

    # 7. Canonical URLs (https://, http://, wss://)
    for m in _URL_RE.finditer(s):
        cleaned = _clean_url(m.group(0))
        if len(cleaned) > 8 and REDACTED not in cleaned:
            add_fact("url", norm_key or "url", cleaned, _normalize_url(cleaned), "info", needle=cleaned)


def dump_sanitized_json(sanitized_obj: Any) -> str:
    return json.dumps(sanitized_obj, ensure_ascii=False, separators=(",", ":"))
