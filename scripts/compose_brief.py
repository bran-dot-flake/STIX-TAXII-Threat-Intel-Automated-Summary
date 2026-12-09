#!/usr/bin/env python3
"""Compose a bounded narrative for one already sanitized public edition."""

import argparse
import json
import os
from pathlib import Path
from ti_brief.cli import load_env, required, run_lock
from ti_brief.http import Http
from ti_brief.publication import validate_snapshot
from ti_brief.briefing_public import enrich_snapshot
from ti_brief.narrative import compose
from ti_brief.report import atomic_write


def compose_weekly(args, snapshot):
    from ti_brief import executive
    from ti_brief.editorial import digest

    package = executive.candidate(
        snapshot, revision=args.revise_latest or getattr(args, "draft_only", False)
    )
    if package is None:
        print(json.dumps({"status": "weekly-not-due"}))
        return 0
    key = digest("editorial:weekly:" + package["window_end"])[:24]
    proof = executive.evidence_digest(package)
    proposal = args.cache_dir / "review" / (key + "-" + proof[:16] + ".json")
    if getattr(args, "draft_only", False):
        result = None
    elif os.environ.get("TI_WEEKLY_COMPOSITION", "factual") == "factual":
        from ti_brief.synthesis import automatic as factual_edition

        result = factual_edition(package)
    else:
        result = executive.fallback(package)
    draft_only = getattr(args, "draft_only", False)
    from ti_brief.weekly_digest import edition as verified_digest

    if result is None and proposal.exists() and not args.retry_draft:
        if draft_only:
            print(json.dumps({"status": "weekly-held-for-review", "edition": key}))
            return 0
        result = verified_digest(package)
    if result is None:
        try:
            provider = os.environ.get("TI_EDITORIAL_PROVIDER", "ollama")
            if provider not in {"ollama", "openai"}:
                raise ValueError("Unknown editorial writer provider")
            if provider == "openai":
                required("OPENAI_API_KEY")
                attempt = args.cache_dir / "attempts" / (key + "-openai.json")
                if attempt.exists() and not args.retry_draft:
                    print(
                        json.dumps(
                            {
                                "status": "hosted-attempt-already-recorded",
                                "edition": key,
                            }
                        )
                    )
                    if draft_only:
                        return 0
                    result = verified_digest(package)
                if result is None:
                    atomic_write(
                        attempt,
                        json.dumps(
                            {
                                "edition": key,
                                "evidence_digest": proof,
                                "status": "attempted",
                            }
                        )
                        + "\n",
                    )
            if provider == "ollama" and Path("/proc/meminfo").exists():
                mem = dict(
                    line.split(":", 1)
                    for line in Path("/proc/meminfo").read_text().splitlines()
                )
                if int(mem["MemAvailable"].split()[0]) < 3500 * 1024:
                    raise RuntimeError(
                        "Insufficient available memory for editorial inference"
                    )
            if result is None:
                result = executive.compose(
                    Http(timeout=900, retries=0),
                    os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"),
                    (
                        os.environ.get("OPENAI_MODEL", "gpt-6.1-sol")
                        if provider == "openai"
                        else required("OLLAMA_MODEL")
                    ),
                    package,
                    provider=provider,
                )
        except executive.NeedsReview as exc:
            atomic_write(
                proposal,
                json.dumps(
                    {
                        "status": "requires-review",
                        "reason": str(exc),
                        "diagnostics": exc.diagnostics,
                        "package": package,
                        "draft": exc.draft,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )
            print(
                json.dumps(
                    {
                        "status": "weekly-held-for-review",
                        "edition": key,
                        "reason": str(exc),
                    }
                )
            )
            if draft_only:
                return 0
            result = verified_digest(package)
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            print(
                json.dumps(
                    {"status": "weekly-retained", "error_type": type(exc).__name__}
                )
            )
            if draft_only:
                return 0
            result = verified_digest(package)
    if getattr(args, "draft_only", False):
        raise ValueError("Private draft cannot update an accepted edition cache")
    atomic_write(
        args.cache_dir / (key + ".json"),
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
    )
    print(
        json.dumps(
            {
                "status": "weekly-composed",
                "mode": result["mode"],
                "topics": len(result["topics"]),
            }
        )
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--snapshot", type=Path, default=Path("data/publication/snapshot.json")
    )
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument(
        "--draft-only",
        action="store_true",
        help="Generate a private draft from the latest accepted weekly evidence; never publishes or updates its accepted cache",
    )
    parser.add_argument(
        "--editorial",
        action="store_true",
        help="Compose the publication-wide edition, independent of the private batch",
    )
    parser.add_argument(
        "--revise-latest",
        action="store_true",
        help="Explicit editorial revision using the latest weekly edition frozen evidence",
    )
    parser.add_argument(
        "--retry-draft",
        action="store_true",
        help="Explicitly replace a pending unreviewed proposal",
    )
    args = parser.parse_args()
    if args.draft_only and not args.editorial:
        parser.error("--draft-only requires --editorial")
    if (args.revise_latest or args.retry_draft) and not args.editorial:
        parser.error("Revision/retry applies only to --editorial")
    args.cache_dir = args.cache_dir or Path(
        "data/editorial" if args.editorial else "data/narrative"
    )
    load_env(Path(".env"))
    if os.name != "nt":
        os.umask(0o077)
    try:
        with run_lock(args.cache_dir / "compose.lock"):
            snapshot = validate_snapshot(
                json.loads(args.snapshot.read_text(encoding="utf-8"))
            )
            if args.editorial:
                return compose_weekly(args, snapshot)
            enrich_snapshot(snapshot)
            if not snapshot["reports"]:
                raise ValueError("No public edition available")
            report = snapshot["reports"][0]
            narrative = compose(
                Http(timeout=600, retries=0),
                os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"),
                required("OLLAMA_MODEL"),
                report,
            )
            atomic_write(
                args.cache_dir / (report["id"] + ".json"),
                json.dumps(narrative, ensure_ascii=False, indent=2) + "\n",
            )
            print(
                json.dumps(
                    {
                        "status": "composed",
                        "report": report["id"],
                        "mode": narrative["mode"],
                    }
                )
            )
            return 0
    except Exception as exc:
        print(
            json.dumps(
                {"status": "narrative-withheld", "error_type": type(exc).__name__}
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
