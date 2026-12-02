import unittest
from datetime import datetime, timezone
from ti_brief.research import FEEDS, items, validate
from ti_brief.publication import source_url
from ti_brief import artwork, editorial
from test_executive import package


class DiverseSourceTests(unittest.TestCase):
    def test_official_feeds_preserve_attribution_dates_and_licenses(self):
        now = datetime(2026, 12, 2, 18, tzinfo=timezone.utc)
        cases = [
            (
                "cert-eu",
                "https://cert.europa.eu/publications/security-advisories/2026-022/",
                "Wed, 18 Nov 2026 18:30:42 CET",
                "2026-11-18T17:30:42+00:00",
            ),
            (
                "ncsc-uk",
                "https://www.ncsc.gov.uk/news/quantum-update",
                "Tue, 01 Dec 2026 12:00:00 +0000",
                "2026-12-01T12:00:00+00:00",
            ),
        ]
        for source, url, date, expected in cases:
            xml = f"<rss><channel><item><title>New security vulnerabilities</title><description>Researchers describe vulnerabilities and their security implications.</description><link>{url}</link><pubDate>{date}</pubDate></item></channel></rss>"
            rows = items(xml, source, now)
            self.assertEqual(len(rows), 1)
            r = validate(rows[0])
            self.assertEqual(r["published_at"], expected)
            self.assertEqual(r["license"], FEEDS[source]["license"])
            self.assertEqual(r["publisher"], FEEDS[source]["publisher"])

    def test_allowlists_reject_lookalikes_private_paths_and_queries(self):
        for source, url in [
            ("cert-eu", "https://evil.example/publications/security-advisories/a/"),
            ("cert-eu", "https://cert.europa.eu/account/secret"),
            ("ncsc-uk", "https://www.ncsc.gov.uk/login"),
            ("ncsc-uk", "https://www.ncsc.gov.uk/news/report?token=x"),
        ]:
            with self.assertRaises(ValueError):
                source_url(url, source)

    def test_eight_source_health_records_fit_editorial_packet(self):
        p = package()
        for source in ["cert-eu", "ncsc-uk"]:
            p["sources"].append(
                {
                    "id": source,
                    "status": "ok",
                    "attempted_at": p["generated_at"],
                    "last_success_at": p["generated_at"],
                }
            )
        from ti_brief.executive import validate_input

        validate_input(p)

    def test_php_artwork_is_relevant_red_safe_and_history_compatible(self):
        from test_editorial_quality import packet
        from ti_brief.executive import fallback

        edition = fallback(packet())
        art = artwork.make(edition)
        self.assertEqual(art["kind"], "code-integrity")
        self.assertEqual(art["version"], 2)
        self.assertIn("#f07878", art["svg"])
        self.assertNotIn("<image", art["svg"])
        self.assertEqual(artwork.sanitize(art["svg"]), art["svg"])
