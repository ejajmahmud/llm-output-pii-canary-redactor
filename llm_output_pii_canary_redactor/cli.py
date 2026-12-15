"""CLI entrypoint for llm-output-pii-canary-redactor."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import RedactionError, RedactionVault, redact_text


DEMO_TEXT = (
    "Email alice@example.com, SSN 123-45-6789, IP 10.24.8.15, "
    "key sk-proj-AbCdEf1234567890XyZ123, canary CANARY-ALPHA-9988."
)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llm-output-pii-canary-redactor",
        description="Format-preservingly redact PII, API keys, high-entropy secrets, and canary tokens.",
    )
    parser.add_argument("--text", default=None, help="Inline text to redact")
    parser.add_argument("--input-file", default=None, help="Path to text file to redact")
    parser.add_argument("--canary", action="append", default=[], help="Canary token to detect")
    parser.add_argument("--entropy-threshold", type=float, default=3.8, help="Shannon entropy threshold")
    parser.add_argument("--typed-tokens", action="store_true", help="Use <VAULT:KIND:HASH> instead of format-preserving tokens")
    parser.add_argument("--restore", action="store_true", help="Include round-trip restored text check in output")
    parser.add_argument("--demo", action="store_true", help="Run built-in PII & secret redaction demo")
    args = parser.parse_args(argv)

    try:
        text = Path(args.input_file).read_text(encoding="utf-8") if args.input_file else (args.text if args.text is not None else DEMO_TEXT)
        canaries = args.canary if args.canary else ["CANARY-ALPHA-9988"]
        vault = RedactionVault(format_preserving=not args.typed_tokens)
        res = redact_text(text, vault=vault, canary_tokens=canaries, entropy_threshold=args.entropy_threshold)
        out = res.to_dict()
        if args.restore:
            out["restored_matches_input"] = vault.restore(res.redacted_text) == text
        print(json.dumps(out, indent=2))
        return 0
    except (RedactionError, OSError) as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
