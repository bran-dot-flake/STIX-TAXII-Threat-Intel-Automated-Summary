"""Private UTC-day reservation ledger for this deployment's hosted writer.

This is a project limit, not visibility into an organization's incentive balance.
Failed requests keep their reservation because a timeout may still be billed.
"""

import json
import os
from datetime import date, datetime, timezone
from pathlib import Path
from .cli import run_lock
from .report import atomic_write


def reserve_tokens(input_tokens, output_tokens, path=None, now=None):
    limit = int(os.environ.get("OPENAI_DAILY_TOKEN_LIMIT", "20000"))
    if not 1 <= limit <= 20000:
        raise ValueError("Hosted daily token limit must be between 1 and 20000")
    if (
        type(input_tokens) is not int
        or not 0 <= input_tokens <= 8000
        or type(output_tokens) is not int
        or not 1 <= output_tokens <= 2000
    ):
        raise ValueError("Hosted request token bound exceeded")
    path = Path(
        path
        or os.environ.get("OPENAI_BUDGET_FILE", "data/editorial/openai-budget.json")
    )
    day = (
        (now or datetime.now(timezone.utc)).astimezone(timezone.utc).date().isoformat()
    )
    with run_lock(path.with_suffix(".lock")):
        previous = (
            json.loads(path.read_text(encoding="utf-8"))
            if path.exists()
            else {"day": day, "reserved_tokens": 0}
        )
        if (
            set(previous) != {"day", "reserved_tokens"}
            or type(previous["reserved_tokens"]) is not int
            or previous["reserved_tokens"] < 0
        ):
            raise ValueError("Invalid hosted token ledger")
        if (
            not isinstance(previous["day"], str)
            or date.fromisoformat(previous["day"]).isoformat() != previous["day"]
            or previous["day"] > day
        ):
            raise ValueError("Hosted token ledger clock mismatch")
        used = previous["reserved_tokens"] if previous["day"] == day else 0
        requested = input_tokens + output_tokens
        if used + requested > limit:
            raise ValueError("Hosted writer daily token allowance exhausted")
        atomic_write(
            path, json.dumps({"day": day, "reserved_tokens": used + requested}) + "\n"
        )
    return requested
