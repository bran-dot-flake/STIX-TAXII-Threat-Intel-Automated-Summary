import json, os, tempfile, unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch, Mock
from ti_brief.token_budget import reserve_tokens
from ti_brief.writer import request


class TokenBudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "budget.json"
        env = patch.dict(
            os.environ,
            {"OPENAI_BUDGET_FILE": str(self.path), "OPENAI_DAILY_TOKEN_LIMIT": "5000"},
        )
        env.start()
        self.addCleanup(env.stop)

    def test_reserves_full_output_allowance_and_blocks_overage(self):
        reserve_tokens(1000, 2000)
        with self.assertRaises(ValueError):
            reserve_tokens(1000, 2000)
        self.assertEqual(json.loads(self.path.read_text())["reserved_tokens"], 3000)

    def test_utc_reset_is_independent_of_host_timezone(self):
        at = datetime(2026, 12, 2, 23, 59, tzinfo=timezone.utc)
        reserve_tokens(1000, 2000, now=at)
        reserve_tokens(1000, 2000, now=at + timedelta(minutes=2))
        self.assertEqual(
            json.loads(self.path.read_text()),
            {"day": "2026-12-03", "reserved_tokens": 3000},
        )

    def test_corrupt_or_future_ledger_fails_closed(self):
        for text in [
            "not json",
            json.dumps({"day": "bad", "reserved_tokens": 0}),
            json.dumps({"day": "2099-01-01", "reserved_tokens": 0}),
        ]:
            self.path.write_text(text)
            with self.assertRaises(ValueError):
                reserve_tokens(1, 2000)

    def test_count_preflight_blocks_generation_when_request_is_too_large(self):
        http = Mock()
        http.json.return_value = {"input_tokens": 8001}
        with self.assertRaises(ValueError):
            request(
                http,
                "",
                {"model": "gpt-6.1-sol", "messages": [], "format": {"type": "object"}},
                provider="openai",
                api_key="test",
            )
        self.assertEqual(http.json.call_count, 1)
        self.assertTrue(http.json.call_args.args[0].endswith("/input_tokens"))
        self.assertFalse(self.path.exists())

    def test_invalid_counts_and_budget_settings_are_rejected(self):
        for count in [None, True, -1, 8001]:
            with self.assertRaises(ValueError):
                reserve_tokens(count, 2000)
        with patch.dict(os.environ, {"OPENAI_DAILY_TOKEN_LIMIT": "250000"}):
            with self.assertRaises(ValueError):
                reserve_tokens(1, 2000)
