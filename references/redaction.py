"""
Zero-Trust redaction for logs and spans: one module, imported by the formatter and the tool decorator.

    sanitize(obj)      -> JSON-safe copy with secrets and PII masked (recursive)
    redact_text(text)  -> the same for a single string
    find_secrets(text) -> labels of what would be masked (used by validators, never returns values)
    register_secret_values(...) / register_env_secrets() -> exact-value masking for keys
                          that have no recognizable format (RapidAPI, Exa, webhook secrets, ...)

Rules:
- Unknown objects (ToolContext, Session, API clients) become "<TypeName>". str(obj) is never called:
  its repr can contain state, tokens or PII.
- Values under sensitive keys (api_key, token, password, authorization, ...) are masked whatever their type.
- PII mode: LOG_PII_MODE=mask (default) | hash | off. "hash" needs LOG_HASH_SALT, otherwise it falls back
  to "mask": an unsalted hash of an email can be reversed with a dictionary.
"""
import dataclasses
import hashlib
import os
import re
import urllib.parse
from collections.abc import Mapping
from typing import Any, Callable

MASK = "[REDACTED]"
MAX_DEPTH = 6
MAX_ITEMS = 50
DEFAULT_MAX_STR = 8000

# --- key names -------------------------------------------------------------------------------------
_SENSITIVE_KEY = re.compile(
    r"(?:^|[_\-.])(?:pass(?:word|wd)?|pwd|secret|token|api[_\-]?key|apikey|key|auth(?:orization)?|"
    r"cookie|set[_\-]cookie|credentials?|private[_\-]?key|signature|sig|dsn|cvv|cvc|iban|card(?:[_\-]?number)?)"
    r"(?:$|[_\-.])",
    re.IGNORECASE,
)
_SAFE_KEYS = {"max_tokens", "input_tokens", "output_tokens", "total_tokens", "token_count", "key_count"}


def is_sensitive_key(key: str) -> bool:
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()  # accessToken -> access_token
    return snake not in _SAFE_KEYS and bool(_SENSITIVE_KEY.search(snake))


# --- string patterns: specific formats first, generic ones last -------------------------------------
# A word boundary, or right after a percent-escape: in "%3DAIza..." the "D" and the "A" have no \b between them.
_START = r"(?:\b|(?<=%[0-9A-Fa-f]{2}))"
_SECRET_PATTERNS = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(_START + r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("GOOGLE_API_KEY", re.compile(_START + r"AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")),
    ("GOOGLE_OAUTH_TOKEN", re.compile(_START + r"ya29\.[0-9A-Za-z_\-]{20,}")),
    ("GOOGLE_REFRESH_TOKEN", re.compile(r"(?<![\w/])1//[0-9A-Za-z_\-]{20,}")),
    # the token sits in the URL path right after "bot" (/bot<token>/sendMessage), where \b does not match
    ("TELEGRAM_BOT_TOKEN", re.compile(r"(?<!\d)\d{8,12}(?::|%3[Aa])[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])")),
    ("ANTHROPIC_KEY", re.compile(_START + r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OPENAI_KEY", re.compile(_START + r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("GITHUB_TOKEN", re.compile(_START + r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("GITLAB_TOKEN", re.compile(_START + r"glpat-[A-Za-z0-9_\-]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(_START + r"(?:AKIA|ASIA)[0-9A-Z]{16}\b")),  # ASIA: temporary credentials
    ("GOOGLE_CLIENT_SECRET", re.compile(_START + r"GOCSPX-[A-Za-z0-9_\-]{20,}")),
    ("STRIPE_KEY", re.compile(_START + r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("STRIPE_WEBHOOK_SECRET", re.compile(_START + r"whsec_[A-Za-z0-9+/]{24,}=*")),
    ("HUGGINGFACE_TOKEN", re.compile(_START + r"hf_[A-Za-z0-9]{30,}")),
    ("GROQ_KEY", re.compile(_START + r"gsk_[A-Za-z0-9]{30,}")),
    ("XAI_KEY", re.compile(_START + r"xai-[A-Za-z0-9]{30,}")),
    ("REPLICATE_TOKEN", re.compile(_START + r"r8_[A-Za-z0-9]{30,}")),
    ("SENDGRID_KEY", re.compile(_START + r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{30,}")),
    ("NPM_TOKEN", re.compile(_START + r"npm_[A-Za-z0-9]{36}")),
    ("PYPI_TOKEN", re.compile(_START + r"pypi-AgE[A-Za-z0-9_\-]{30,}")),
    ("SHOPIFY_TOKEN", re.compile(_START + r"shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}")),
    ("META_ACCESS_TOKEN", re.compile(_START + r"EAA[A-Za-z0-9]{60,}")),
    ("LOGFIRE_TOKEN", re.compile(_START + r"pylf_v\d+_[A-Za-z0-9_]{20,}")),
    ("SLACK_TOKEN", re.compile(_START + r"xox[abprs]-[A-Za-z0-9\-]{10,}")),
]

# (label, pattern, replacement) — the prefix is kept, only the value is masked
_CONTEXT_PATTERNS = [
    ("AUTH_HEADER", re.compile(r"(?i)\b(authorization\\{0,8}[\"']?\s*[:=]\s*\\{0,8}[\"']?(?:bearer|basic|token)\s+)(?!\[REDACTED)(?:[^\s\"',;)\\]|\\(?!\\{0,8}[\"']))+"), r"\1" + MASK),
    ("BEARER", re.compile(r"(?i)\b(bearer\s+)(?!\[REDACTED)[A-Za-z0-9._~+/\-]{12,}=*"), r"\1" + MASK),
    ("URL_PASSWORD", re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^:/\s@]+:)(?!\[REDACTED)[^@/\s]+(@)"), r"\1" + MASK + r"\2"),
    # webhooks whose URL path IS the credential; errors often show the path without the host
    ("SLACK_WEBHOOK", re.compile(r"(/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/)[A-Za-z0-9]{16,}"), r"\1" + MASK),
    ("DISCORD_WEBHOOK", re.compile(r"(/webhooks/\d{15,}/)[A-Za-z0-9_\-]{40,}"), r"\1" + MASK),
    ("URL_QUERY_SECRET", re.compile(
        r"(?i)([?&](?:key|api[_\-]?key|apikey|token|access_token|id_token|refresh_token|client_secret|secret|"
        r"password|passwd|sig|signature|auth)=)(?!\[REDACTED)(?:[^&#\s\"'<>\\]|\\(?!\\{0,8}[\"']))+"), r"\1" + MASK),
    ("KEY_VALUE_SECRET", re.compile(
        r"(?i)\b((?:[a-z0-9]+[_\-])*(?:api[_\-]?key|apikey|secret|token|password|passwd|pwd|access[_\-]?key)"
        # \\{0,8}: the quotes are escaped when JSON is stored inside a JSON string (tool results in spans)
        r"\\{0,8}[\"']?\s*[:=]\s*\\{0,8}[\"']?)(?!\[REDACTED)(?:[^\"'\s,;}&\\]|\\(?!\\{0,8}[\"'])){4,}"), r"\1" + MASK),
]

# images, audio and files inlined as data URIs: useless in a log, and they may hold personal data
_DATA_URI = re.compile(r"data:([\w.+\-]+/[\w.+\-]+)?(?:;[\w.+\-]+=[\w.+\-]+)*;base64,([A-Za-z0-9+/_\-]{64,}={0,2})")

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[\s\-.]?\(?\d{1,4}\)?){2,5}")
_CARD = re.compile(r"(?<![\w-])(?:\d[ \-]?){12,18}\d(?![\w-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")

_exact_secrets: dict[str, str] = {}  # value -> label


def _url_forms(value: str) -> set[str]:
    """The value as is and percent-encoded the ways HTTP libraries write it into URLs (%3A and %3a)."""
    encoded = {urllib.parse.quote(value, safe=""), urllib.parse.quote(value), urllib.parse.quote_plus(value)}
    lower = {re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), e) for e in encoded}
    return {value} | encoded | lower


def register_secret_values(**named_values: str) -> None:
    """Mask these exact values everywhere, also percent-encoded, e.g. register_secret_values(RAPIDAPI_KEY=...).

    Call it for secrets that do not come from environment variables (a secret manager, a config file)."""
    for name, value in named_values.items():
        if value and len(value) >= 8:
            for form in _url_forms(value):
                _exact_secrets[form] = name


_NOT_SECRET_ENV = {"PWD", "OLDPWD", "SSH_AUTH_SOCK", "GPG_AGENT_INFO"}


def _looks_like_path(value: str) -> bool:
    return value.startswith(("/", "~")) or bool(re.match(r"^[A-Za-z]:[\\/]", value))


def register_env_secrets(environ: Mapping[str, str] | None = None) -> list[str]:
    """Register values of env vars whose NAME looks sensitive. Returns the registered names (not values)."""
    env = os.environ if environ is None else environ
    names = [n for n, v in env.items()
             if v and len(v) >= 8 and n.upper() not in _NOT_SECRET_ENV and not _looks_like_path(v)
             and is_sensitive_key(n)]
    register_secret_values(**{n: env[n] for n in names})
    return names


def _luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


def _pii_replacer(label: str) -> Callable[[str], str]:
    mode = os.getenv("LOG_PII_MODE", "mask").lower()
    salt = os.getenv("LOG_HASH_SALT", "")
    if mode == "hash" and salt:
        return lambda v: f"[{label}:h={hashlib.sha256((salt + v).encode()).hexdigest()[:10]}]"
    return lambda v: f"[REDACTED_{label}]"


def _redact_pii(text: str) -> str:
    if os.getenv("LOG_PII_MODE", "mask").lower() == "off":
        return text
    email, phone, card, iban = (_pii_replacer(x) for x in ("EMAIL", "PHONE", "CARD", "IBAN"))
    text = _EMAIL.sub(lambda m: email(m.group(0)), text)

    def _card(m):
        digits = re.sub(r"\D", "", m.group(0))
        return card(digits) if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    text = _CARD.sub(_card, text)
    text = _IBAN.sub(lambda m: iban(m.group(0)) if _iban_ok(m.group(0)) else m.group(0), text)

    def _phone(m):
        digits = re.sub(r"\D", "", m.group(0))
        return phone(digits) if 8 <= len(digits) <= 15 else m.group(0)

    return _PHONE.sub(_phone, text)


def redact_text(text: str, max_len: int = DEFAULT_MAX_STR, *, pii: bool = True) -> str:
    """Mask secrets and PII in one string. pii=False: secrets only (for technical ids that can look like a card)."""
    if not text:
        return text
    text = _DATA_URI.sub(lambda m: f"[BASE64:{m.group(1) or 'data'}, {len(m.group(2)) * 3 // 4} bytes]", text)
    for value, name in sorted(_exact_secrets.items(), key=lambda kv: -len(kv[0])):
        if value in text:
            text = text.replace(value, f"[REDACTED_ENV:{name}]")
    for label, pat in _SECRET_PATTERNS:
        text = pat.sub(f"[REDACTED_{label}]", text)
    for _, pat, repl in _CONTEXT_PATTERNS:
        text = pat.sub(repl, text)
    if pii:
        text = _redact_pii(text)
    if len(text) > max_len:
        text = text[:max_len] + f"...[TRUNCATED {len(text) - max_len} chars]"
    return text


def find_secrets(text: str) -> list[str]:
    """Labels of secrets/PII present in text. Never returns the values themselves."""
    found = [name for value, name in _exact_secrets.items() if value in text]
    found += [label for label, pat in _SECRET_PATTERNS if pat.search(text)]
    found += [label for label, pat, _ in _CONTEXT_PATTERNS if pat.search(text)]
    if _EMAIL.search(text):
        found.append("EMAIL")
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            found.append("CARD")
            break
    return sorted(set(found))


def type_name(obj: Any) -> str:
    return f"<{type(obj).__name__}>"


def sanitize(obj: Any, *, max_str: int = DEFAULT_MAX_STR, _depth: int = 0) -> Any:
    """Recursive JSON-safe copy with secrets and PII masked."""
    if obj is None or isinstance(obj, (bool, float)):
        return obj
    if isinstance(obj, int):
        digits = str(abs(obj))
        return MASK if 13 <= len(digits) <= 19 and _luhn_ok(digits) else obj
    if isinstance(obj, str):
        return redact_text(obj, max_str)
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return f"[BYTES:{len(obj)}]"
    if _depth >= MAX_DEPTH:
        return "[MAX_DEPTH]"
    nxt = _depth + 1
    if isinstance(obj, Mapping):
        out = {}
        for i, (k, v) in enumerate(obj.items()):
            if i >= MAX_ITEMS:
                out["..."] = f"[+{len(obj) - MAX_ITEMS} items]"
                break
            key = k if isinstance(k, str) else (str(k) if isinstance(k, (int, float, bool)) else type_name(k))
            out[key] = MASK if is_sensitive_key(key) else sanitize(v, max_str=max_str, _depth=nxt)
        return out
    if isinstance(obj, (list, tuple, set, frozenset)):
        items = list(obj)
        out = [sanitize(v, max_str=max_str, _depth=nxt) for v in items[:MAX_ITEMS]]
        if len(items) > MAX_ITEMS:
            out.append(f"[+{len(items) - MAX_ITEMS} items]")
        return out
    if hasattr(obj, "model_dump") and callable(obj.model_dump):  # pydantic v2
        try:
            return sanitize(obj.model_dump(mode="json"), max_str=max_str, _depth=nxt)
        except Exception:  # noqa: BLE001
            return type_name(obj)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        try:
            return sanitize(dataclasses.asdict(obj), max_str=max_str, _depth=nxt)
        except Exception:  # noqa: BLE001
            return type_name(obj)
    return type_name(obj)


def shape(value: Any) -> dict:
    """Metadata only, never the value itself: type, length, keys. Safe to log by default."""
    out = {"type": type(value).__name__}
    if isinstance(value, (str, bytes, list, tuple, set, dict)):
        out["len"] = len(value)
    if isinstance(value, dict):
        out["keys"] = sorted(str(k) for k in list(value)[:20])
    elif isinstance(value, (list, tuple)) and value and isinstance(value[0], dict):
        out["item_keys"] = sorted(str(k) for k in list(value[0])[:20])
    elif hasattr(value, "model_fields"):  # pydantic model
        out["keys"] = sorted(type(value).model_fields)[:20]
    return out
