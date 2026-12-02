import copy, json, os, tempfile, unittest
from pathlib import Path
from argparse import Namespace
from unittest.mock import Mock, patch
from ti_brief import executive as e, synthesis, factual
from ti_brief.writer import request
from ti_brief.http import RemoteError
from scripts import compose_brief


def packet():
    return json.loads(
        (Path(__file__).parent / "fixtures/weekly-2026-11-30.json").read_text(
            encoding="utf-8"
        )
    )


class EditorialQualityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(
            os.environ,
            {
                "OPENAI_BUDGET_FILE": str(Path(tmp.name) / "budget.json"),
                "OPENAI_DAILY_TOKEN_LIMIT": "20000",
            },
        )
        env.start()
        self.addCleanup(env.stop)

    def test_unreviewed_title_only_notice_cannot_advance_a_weekly(self):
        p = packet()
        with patch.object(e, "registry", return_value=[]):
            self.assertIsNone(synthesis.automatic(p))
        self.assertEqual(
            factual.edition(p)["version"], 4
        )  # frozen historical format still validates

    def test_both_repaired_weeks_have_reviewed_claims_and_substantive_copy(self):
        for date in ["2026-11-23", "2026-11-30"]:
            p = json.loads(
                (Path(__file__).parent / f"fixtures/weekly-{date}.json").read_text(
                    encoding="utf-8"
                )
            )
            result = e.fallback(p)
            e.validate_edition(result)
            self.assertEqual(result["version"], 3)
            self.assertTrue(result["approval_id"])
            self.assertEqual(len(result["plan"]["overview"]), 2)
            self.assertGreater(
                sum(
                    len(c["text"].split())
                    for para in result["plan"]["overview"]
                    for c in para
                ),
                75,
            )
            self.assertNotIn("published a report titled", json.dumps(result["plan"]))

    def test_explicit_correction_preserves_frozen_input_and_publication_date(self):
        old = factual.edition(packet(), published_at="2026-11-30T09:00:00+00:00")
        untouched = factual.edition(
            json.loads(
                (Path(__file__).parent / "fixtures/weekly-2026-11-16.json").read_text()
            )
        )
        s = {"editions": [old, untouched]}
        before = copy.deepcopy(s)
        changed = e.apply_reviewed_revisions(s, "2026-12-02T18:00:00+00:00")
        self.assertEqual(changed, [old["id"]])
        self.assertEqual(s["editions"][0]["input"], before["editions"][0]["input"])
        self.assertEqual(s["editions"][0]["published_at"], old["published_at"])
        self.assertEqual(s["editions"][1], untouched)
        self.assertEqual(e.apply_reviewed_revisions(s, "2026-12-02T19:00:00+00:00"), [])

    def test_hosted_writer_is_bounded_fixed_endpoint_and_not_an_approval(self):
        http = Mock()
        generated = {
            "status": "completed",
            "output": [
                {"type": "message", "content": [{"type": "output_text", "text": "{}"}]}
            ],
            "usage": {"output_tokens": 5},
        }
        http.json.side_effect = lambda url, *a, **kw: (
            {"input_tokens": 50} if url.endswith("/input_tokens") else generated
        )
        payload = {
            "model": "gpt-6.1-sol",
            "messages": [{"role": "user", "content": "public evidence"}],
            "format": {"type": "object"},
        }
        result = request(
            http,
            "https://ignored.invalid",
            payload,
            provider="openai",
            api_key="test-only",
        )
        self.assertEqual(
            http.json.call_args.args[0], "https://api.openai.com/v1/responses"
        )
        body = http.json.call_args.args[1]
        self.assertFalse(body["store"])
        self.assertEqual(body["max_output_tokens"], 2000)
        self.assertNotIn("tools", body)
        self.assertNotIn("approval", result)
        with self.assertRaises(ValueError):
            request(
                http,
                "",
                dict(payload, messages=[{"role": "user", "content": "x" * 33000}]),
                provider="openai",
                api_key="test-only",
            )
        generated.clear()
        generated.update(status="incomplete")
        with self.assertRaises(RemoteError):
            request(http, "", payload, provider="openai", api_key="test-only")

    def test_hosted_raw_prose_remains_private_and_repeat_is_not_billed(self):
        from test_executive import snapshot

        s = snapshot()
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {
                    "TI_WEEKLY_COMPOSITION": "reviewed",
                    "TI_EDITORIAL_PROVIDER": "openai",
                    "OPENAI_API_KEY": "test-only",
                },
            ),
            patch.object(e, "fallback", return_value=None),
            patch.object(
                e,
                "compose",
                side_effect=e.NeedsReview(
                    {"headline": "Unverified"}, "review required"
                ),
            ) as writer,
        ):
            args = Namespace(
                cache_dir=Path(tmp), revise_latest=False, retry_draft=False
            )
            before = copy.deepcopy(s)
            self.assertEqual(compose_brief.compose_weekly(args, s), 0)
            self.assertEqual(compose_brief.compose_weekly(args, s), 0)
            self.assertEqual(writer.call_count, 1)
            self.assertEqual(s, before)
            self.assertEqual(writer.call_args.kwargs["provider"], "openai")
            files = list(Path(tmp).rglob("*.json"))
            self.assertTrue(files)
            self.assertNotIn("test-only", "".join(p.read_text() for p in files))

    def test_failed_hosted_attempt_is_not_automatically_retried(self):
        from test_executive import snapshot

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {
                    "TI_WEEKLY_COMPOSITION": "reviewed",
                    "TI_EDITORIAL_PROVIDER": "openai",
                    "OPENAI_API_KEY": "test-only",
                },
            ),
            patch.object(e, "fallback", return_value=None),
            patch.object(e, "compose", side_effect=RemoteError("timeout")) as writer,
        ):
            args = Namespace(
                cache_dir=Path(tmp), revise_latest=False, retry_draft=False
            )
            compose_brief.compose_weekly(args, snapshot())
            compose_brief.compose_weekly(args, snapshot())
            self.assertEqual(writer.call_count, 1)
