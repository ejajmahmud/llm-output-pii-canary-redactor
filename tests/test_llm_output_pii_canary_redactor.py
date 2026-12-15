"""Unit tests for llm_output_pii_canary_redactor."""
import io
import json
import unittest
from contextlib import redirect_stdout

from llm_output_pii_canary_redactor import (
    RedactionError,
    RedactionVault,
    StreamingRedactor,
    calculate_shannon_entropy,
    luhn_check,
    redact_text,
)
from llm_output_pii_canary_redactor.cli import main


class TestLlmOutputPiiCanaryRedactor(unittest.TestCase):
    def test_format_preserving_redaction_and_restore(self) -> None:
        vault = RedactionVault(secret_key=b"test-vault-key-123", format_preserving=True)
        src = "Contact bob.smith@acme.org or 415-555-2671, SSN 123-45-6789, IP 10.1.2.3, key sk-proj-AbCdEf1234567890XyZ."
        res = redact_text(src, vault=vault)
        kinds = {m.kind for m in res.matches}
        self.assertEqual(kinds, {"EMAIL", "PHONE", "SSN", "IPV4", "API_KEY"})
        self.assertNotIn("bob.smith@acme.org", res.redacted_text)
        self.assertNotIn("123-45-6789", res.redacted_text)
        self.assertNotIn("sk-proj-AbCdEf1234567890XyZ", res.redacted_text)
        self.assertIn("@redacted.invalid", res.redacted_text)
        self.assertEqual(vault.restore(res.redacted_text), src)

    def test_streaming_redactor_catches_split_secret_across_chunks(self) -> None:
        vault = RedactionVault(secret_key=b"stream-key-9999", format_preserving=False)
        stream = StreamingRedactor(vault=vault, canary_tokens=["CANARY-777"], overlap_chars=32)
        chunks = [
            "Here is a long prefix message before the secret ",
            "token sk-proj-Split",
            "SecretValue1234567890 ",
            "and CANARY-777 trailing words.",
        ]
        emitted = "".join(stream.feed(c) for c in chunks) + stream.flush()
        self.assertNotIn("sk-proj-SplitSecretValue1234567890", emitted)
        self.assertNotIn("CANARY-777", emitted)
        self.assertEqual(stream.canary_hits, ["CANARY-777"])
        self.assertEqual(vault.restore(emitted), "".join(chunks))

    def test_luhn_entropy_and_invalid_ssn_ignored(self) -> None:
        self.assertTrue(luhn_check("4532015112830366"))
        self.assertFalse(luhn_check("4532015112830367"))
        self.assertGreater(calculate_shannon_entropy("aB9$kL2!mP8@qZ4#xR7"), 3.8)
        # Invalid SSN area 000 / 666 must not match SSN
        res = redact_text("Invalid SSNs 000-12-3456 and 666-12-3456")
        self.assertEqual(res.matches, ())

    def test_errors(self) -> None:
        with self.assertRaises(RedactionError):
            RedactionVault(secret_key=b"short")
        with self.assertRaises(RedactionError):
            redact_text("hi", entropy_threshold=-1.0)
        with self.assertRaises(RedactionError):
            StreamingRedactor(overlap_chars=4)

    def test_cli_demo_and_restore(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--restore"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertGreaterEqual(data["match_count"], 4)
        self.assertTrue(data["restored_matches_input"])
        self.assertEqual(data["canary_hits"], ["CANARY-ALPHA-9988"])


if __name__ == "__main__":
    unittest.main()
