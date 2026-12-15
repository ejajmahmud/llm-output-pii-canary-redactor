"""LLM Output PII & Canary Redactor: streaming format-preserving PII/secret redaction."""
from .core import (
    RedactionError,
    RedactionMatch,
    RedactionResult,
    RedactionVault,
    StreamingRedactor,
    calculate_shannon_entropy,
    luhn_check,
    redact_text,
)

__version__ = "0.1.0"
__all__ = [
    "RedactionError",
    "RedactionMatch",
    "RedactionResult",
    "RedactionVault",
    "StreamingRedactor",
    "calculate_shannon_entropy",
    "luhn_check",
    "redact_text",
]
