import copy
import json
import os
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from ti_brief import executive as e, weekly_digest as w, editorial
from ti_brief.publication import empty_snapshot, validate_snapshot
from scripts import compose_brief


def package():
    return json.loads(
        (Path(__file__).parent / "fixtures/weekly-2026-12-07.json").read_text(
            encoding="utf-8"
        )
    )


def snapshot():
    p = package()
    s = empty_snapshot()
    s.update(
        exported_at=p["generated_at"],
        collected_at=p["generated_at"],
        sources=p["sources"],
        records=p["records"],
        news=p["news"],
        editions=[],
    )
    e.prepare(s)
    return s


class WeeklyDigestTests(unittest.TestCase):
    def test_current_review_is_source_bound_and_covers_all_selected_entries(self):
        p = package()
        result = e.fallback(p)
        self.assertIsNotNone(result)
        editorial.validate_edition(result)
        cited = {uid for c in e.claims(result["plan"]) for uid in c["evidence_ids"]}
        self.assertEqual(cited, {r["id"] for r in p["records"]})

    def test_fallback_cannot_accept_prose_numbers_or_tampered_source_text(self):
        result = w.edition(package())
        editorial.validate_edition(result)
        self.assertEqual(result["version"], 6)
        for field in ("headline", "mode"):
            changed = copy.deepcopy(result)
            changed[field] = "invented"
            with self.assertRaises(ValueError):
                editorial.validate_edition(changed)
        changed = copy.deepcopy(result)
        changed["plan"]["overview"][1][0][
            "text"
        ] = "An attacker compromised every customer."
        with self.assertRaises(ValueError):
            editorial.validate_edition(changed)
        for field in ("action", "description", "published_at"):
            changed = copy.deepcopy(result)
            changed["input"]["records"][0][field] += " altered"
            with self.assertRaises(ValueError):
                editorial.validate_edition(changed)

    def test_paid_attempt_receipt_cannot_stall_weekly_publication_or_retry(self):
        s = snapshot()
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(
                os.environ,
                {
                    "TI_EDITORIAL_PROVIDER": "openai",
                    "OPENAI_API_KEY": "test-only",
                    "TI_WEEKLY_COMPOSITION": "reviewed",
                },
            ),
            patch.object(e, "fallback", return_value=None),
            patch.object(e, "compose", side_effect=AssertionError("No paid retry")),
        ):
            cache = Path(tmp)
            key = e.digest("editorial:weekly:" + package()["window_end"])[:24]
            receipt = cache / "attempts" / (key + "-openai.json")
            receipt.parent.mkdir()
            receipt.write_text('{"status":"attempted"}', encoding="utf-8")
            args = Namespace(cache_dir=cache, revise_latest=False, retry_draft=False)
            self.assertEqual(compose_brief.compose_weekly(args, s), 0)
            candidate = json.loads(
                (cache / (key + ".json")).read_text(encoding="utf-8")
            )
            self.assertEqual(candidate["version"], 6)
            e.refresh(s, cache_dir=cache, published_at=s["exported_at"])
            validate_snapshot(s)
            self.assertEqual(s["editions"][0]["version"], 6)
            old = copy.deepcopy(s["editions"])
            e.refresh(s, cache_dir=cache)
            self.assertEqual(old, s["editions"])
            self.assertEqual(
                receipt.read_text(encoding="utf-8"), '{"status":"attempted"}'
            )

    def test_repeated_source_with_new_rss_clock_does_not_reenter_brief(self):
        from test_executive import snapshot as old_snapshot, CONFIG

        s = old_snapshot()
        e.refresh(s, config=CONFIG)
        s["exported_at"] = "2026-11-17T14:00:00+00:00"
        for row in s["news"]:
            row["published_at"] = "2026-11-13T12:00:00+00:00"
            row["last_seen"] = s["exported_at"]
        self.assertIsNone(e.candidate(s, CONFIG))
        row = s["news"][0]
        row["excerpt"] += " A measured source update."
        row["modified_at"] = row["content_changed_at"] = row["published_at"]
        self.assertIsNotNone(e.candidate(s, CONFIG))
