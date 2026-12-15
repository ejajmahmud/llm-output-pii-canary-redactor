"""Core PII/secret detector, Luhn/SSN validator, Shannon entropy scanner, and streaming vault."""
import hashlib
import hmac
import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+1[-.\s]?)?(?:\(?[2-9]\d{2}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CC_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
API_KEY_RE = re.compile(
    r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_/+=-])[A-Za-z0-9_/+=-]{24,}(?![A-Za-z0-9_/+=-])")


class RedactionError(Exception):
    """Raised on invalid redaction configuration or vault arguments."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class RedactionMatch:
    """Single detected sensitive span and its replacement vault token."""

    kind: str
    start: int
    end: int
    token: str
    entropy: Optional[float] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "start": self.start,
            "end": self.end,
            "token": self.token,
            "entropy": self.entropy,
        }


@dataclass(frozen=True)
class RedactionResult:
    """Result of scanning and redacting a complete payload."""

    redacted_text: str
    matches: Tuple[RedactionMatch, ...]
    canary_hits: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "redacted_text": self.redacted_text,
            "match_count": len(self.matches),
            "matches": [m.to_dict() for m in self.matches],
            "canary_hits": list(self.canary_hits),
        }


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def luhn_check(digits_or_card: str) -> bool:
    """Validate payment card numbers using the Luhn mod-10 checksum."""
    digits = [int(ch) for ch in digits_or_card if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    return total % 10 == 0


def _has_mixed_char_classes(token: str) -> bool:
    classes = 0
    if any("a" <= c <= "z" for c in token):
        classes += 1
    if any("A" <= c <= "Z" for c in token):
        classes += 1
    if any("0" <= c <= "9" for c in token):
        classes += 1
    if any(c in "_/+=-" for c in token):
        classes += 1
    return classes >= 3


class RedactionVault:
    """Deterministic HMAC-keyed reversible vault supporting format-preserving and typed tokens."""

    def __init__(self, secret_key: bytes = b"default-redaction-vault-key", format_preserving: bool = True) -> None:
        if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 8:
            raise RedactionError("INVALID_KEY", "secret_key must be bytes of length >= 8.")
        self._key = bytes(secret_key)
        self.format_preserving = format_preserving
        self._token_to_secret: Dict[str, str] = {}
        self._secret_to_token: Dict[Tuple[str, str], str] = {}

    def tokenize(self, kind: str, secret: str) -> str:
        cache_key = (kind, secret)
        if cache_key in self._secret_to_token:
            return self._secret_to_token[cache_key]

        digest = hmac.new(self._key, f"{kind}:{secret}".encode("utf-8"), hashlib.sha256).hexdigest()
        short_hex = digest[:8]
        digits = "".join(str(int(digest[i:i + 2], 16) % 10) for i in range(0, 20, 2))

        if not self.format_preserving:
            token = f"<VAULT:{kind}:{short_hex}>"
        elif kind == "EMAIL":
            token = f"user_{short_hex}@redacted.invalid"
        elif kind == "SSN":
            token = f"000-00-{digits[:4]}"
        elif kind == "PHONE":
            token = f"555-01{digits[:2]}-{digits[2:6]}"
        elif kind == "IPV4":
            oct3 = (int(digest[0:2], 16) % 250) + 1
            oct4 = (int(digest[2:4], 16) % 250) + 1
            token = f"192.0.{oct3}.{oct4}"
        elif kind == "CREDIT_CARD":
            token = f"0000-0000-0000-{digits[:4]}"
        elif kind == "CANARY":
            token = f"<CANARY_REDACTED:{short_hex}>"
        else:
            token = f"<SECRET:{kind}:{short_hex}>"

        # Guarantee collision-free mapping
        if token in self._token_to_secret and self._token_to_secret[token] != secret:
            token = f"{token}_{digest[8:12]}"

        self._secret_to_token[cache_key] = token
        self._token_to_secret[token] = secret
        return token

    def restore(self, text: str) -> str:
        """Restore vaulted tokens back to original sensitive values."""
        out = text
        for token in sorted(self._token_to_secret.keys(), key=len, reverse=True):
            out = out.replace(token, self._token_to_secret[token])
        return out


def _collect_spans(
    text: str,
    vault: RedactionVault,
    canary_tokens: Sequence[str],
    entropy_threshold: float,
) -> Tuple[List[Tuple[int, int, str, Optional[float]]], Tuple[str, ...]]:
    candidates: List[Tuple[int, int, str, Optional[float]]] = []
    canary_hits: List[str] = []

    for canary in canary_tokens:
        if not canary:
            continue
        start = 0
        while True:
            idx = text.find(canary, start)
            if idx == -1:
                break
            canary_hits.append(canary)
            candidates.append((idx, idx + len(canary), "CANARY", None))
            start = idx + len(canary)

    for m in API_KEY_RE.finditer(text):
        candidates.append((m.start(), m.end(), "API_KEY", round(calculate_shannon_entropy(m.group(0)), 3)))
    for m in EMAIL_RE.finditer(text):
        candidates.append((m.start(), m.end(), "EMAIL", None))
    for m in SSN_RE.finditer(text):
        candidates.append((m.start(), m.end(), "SSN", None))
    for m in CC_RE.finditer(text):
        if luhn_check(m.group(0)):
            candidates.append((m.start(), m.end(), "CREDIT_CARD", None))
    for m in PHONE_RE.finditer(text):
        candidates.append((m.start(), m.end(), "PHONE", None))
    for m in IPV4_RE.finditer(text):
        try:
            ipaddress.IPv4Address(m.group(0))
            candidates.append((m.start(), m.end(), "IPV4", None))
        except ValueError:
            pass

    for m in HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
        tok = m.group(0)
        if _has_mixed_char_classes(tok):
            ent = calculate_shannon_entropy(tok)
            if ent >= entropy_threshold:
                candidates.append((m.start(), m.end(), "HIGH_ENTROPY", round(ent, 3)))

    # Resolve overlaps: prioritize earlier start, then longer span, then explicit API_KEY/CANARY over generic
    priority = {"CANARY": 0, "API_KEY": 1, "EMAIL": 2, "SSN": 3, "CREDIT_CARD": 4, "PHONE": 5, "IPV4": 6, "HIGH_ENTROPY": 7}
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), priority.get(item[2], 99)))

    selected: List[Tuple[int, int, str, Optional[float]]] = []
    last_end = -1
    for start, end, kind, ent in candidates:
        if start >= last_end:
            selected.append((start, end, kind, ent))
            last_end = end
    return selected, tuple(sorted(set(canary_hits)))


def redact_text(
    text: str,
    vault: Optional[RedactionVault] = None,
    canary_tokens: Sequence[str] = (),
    entropy_threshold: float = 3.8,
) -> RedactionResult:
    """Detect and redact PII, API keys, high-entropy secrets, and canary leaks in a string."""
    if not isinstance(text, str):
        raise RedactionError("INVALID_INPUT", "Input text must be a string.")
    if entropy_threshold <= 0.0:
        raise RedactionError("INVALID_THRESHOLD", "entropy_threshold must be positive.")

    active_vault = vault if vault is not None else RedactionVault()
    spans, canary_hits = _collect_spans(text, active_vault, canary_tokens, entropy_threshold)

    parts: List[str] = []
    matches: List[RedactionMatch] = []
    cursor = 0
    for start, end, kind, ent in spans:
        parts.append(text[cursor:start])
        raw_secret = text[start:end]
        token = active_vault.tokenize(kind, raw_secret)
        parts.append(token)
        matches.append(RedactionMatch(kind=kind, start=start, end=end, token=token, entropy=ent))
        cursor = end
    parts.append(text[cursor:])

    return RedactionResult(
        redacted_text="".join(parts),
        matches=tuple(matches),
        canary_hits=canary_hits,
    )


class StreamingRedactor:
    """Chunk-safe streaming redactor holding a sliding lookbehind buffer across boundaries."""

    def __init__(
        self,
        vault: Optional[RedactionVault] = None,
        canary_tokens: Sequence[str] = (),
        entropy_threshold: float = 3.8,
        overlap_chars: int = 96,
    ) -> None:
        if overlap_chars < 16:
            raise RedactionError("INVALID_OVERLAP", "overlap_chars must be >= 16.")
        self.vault = vault if vault is not None else RedactionVault()
        self.canary_tokens = tuple(canary_tokens)
        self.entropy_threshold = entropy_threshold
        self.overlap_chars = overlap_chars
        self._buffer = ""
        self.matches: List[RedactionMatch] = []
        self.canary_hits: List[str] = []

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buffer += chunk
        if len(self._buffer) <= self.overlap_chars:
            return ""

        safe_cut = len(self._buffer) - self.overlap_chars
        # Advance cut backwards to whitespace so we never slice inside an active token
        ws_idx = max(self._buffer.rfind(" ", 0, safe_cut + 1), self._buffer.rfind("\n", 0, safe_cut + 1))
        if ws_idx > 0:
            emit_raw = self._buffer[: ws_idx + 1]
            self._buffer = self._buffer[ws_idx + 1 :]
        else:
            return ""

        res = redact_text(
            emit_raw,
            vault=self.vault,
            canary_tokens=self.canary_tokens,
            entropy_threshold=self.entropy_threshold,
        )
        self.matches.extend(res.matches)
        for hit in res.canary_hits:
            if hit not in self.canary_hits:
                self.canary_hits.append(hit)
        return res.redacted_text

    def flush(self) -> str:
        if not self._buffer:
            return ""
        res = redact_text(
            self._buffer,
            vault=self.vault,
            canary_tokens=self.canary_tokens,
            entropy_threshold=self.entropy_threshold,
        )
        self._buffer = ""
        self.matches.extend(res.matches)
        for hit in res.canary_hits:
            if hit not in self.canary_hits:
                self.canary_hits.append(hit)
        return res.redacted_text
