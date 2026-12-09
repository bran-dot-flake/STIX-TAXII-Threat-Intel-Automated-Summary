"""Reproducible weekly fallback from public evidence, without approving AI prose.

Version 6 is independent of frozen versions 3–5. Every displayed byte is rebuilt
from the validated source packet; arbitrary drafts never enter this renderer.
"""

import re
from . import executive, factual


def product(row):
    match = re.match(r"^(.{1,180}?) contains? ", row["description"])
    return match[1] if match else row["title"].removesuffix(" Vulnerability")


def claim(text, rows):
    return {"text": text, "evidence_ids": [r["id"] for r in rows]}


def edition(package, published_at=None, revised_at=None):
    # Reuse eligibility, source-health, input and timestamp validation, without
    # changing the original factual renderer or any historical accepted edition.
    result = factual.edition(package, published_at, revised_at)
    lookup = {r["id"]: r for r in package["records"] + package["news"]}
    topics = executive.topics(package)
    selected = {uid for t in topics for uid in t["evidence_ids"]}
    catalog = [
        r
        for r in package["records"]
        if r["source"] == "cisa-kev" and r["id"] in selected
    ]
    news = [r for r in package["news"] if r["id"] in selected]
    overview, impacts, summaries = [], [], []
    if catalog:
        products = list(dict.fromkeys(product(r) for r in catalog))
        overview.append(
            claim(
                f"Selected CISA KEV additions cover {len(catalog)} vulnerabilities affecting "
                + "; ".join(products)
                + ".",
                catalog,
            )
        )
        # Exact descriptions retain authentication requirements, conditions and
        # uncertainty. Attribution makes this a source finding, not a detection.
        for row in catalog:
            impacts.append(
                claim("CISA describes this exposure: " + row["description"], [row])
            )
    for row in news:
        overview.append(
            claim(
                f"{factual.NAMES.get(row['source'], row['source'])}: “{row['title']}”.",
                [row],
            )
        )
    for topic in topics:
        members = [lookup[uid] for uid in topic["evidence_ids"]]
        if topic["kind"] == "catalog":
            headline = "Known-exploited vulnerabilities to review"
            summary = claim(
                f"{len(members)} selected catalog additions; check the listed products against your inventory.",
                members,
            )
        else:
            headline = factual.short_title(members[0])
            summary = claim(
                f"{factual.NAMES.get(members[0]['source'], members[0]['source'])} published “{members[0]['title']}”.",
                members,
            )
        summaries.append(
            {"topic_id": topic["id"], "headline": headline, "summary": summary}
        )
    checks = [
        claim(
            "Compare the listed products and services with your inventory, then review the linked advisories for remediation guidance.",
            catalog or news,
        )
    ]
    if catalog and all(
        "vendor instructions" in r["action"] and "internet exposure" in r["action"]
        for r in catalog
    ):
        checks = [
            claim(
                "CISA calls for vendor-directed mitigations and assessment of each asset’s internet exposure.",
                catalog,
            )
        ]
    if not impacts:
        impacts = [
            claim(
                "These are source reports, not evidence that your environment is affected. Use the linked reporting to confirm the relevant products and conditions.",
                news,
            )
        ]
    plan = {
        "headline": (
            "Weekly exposure review" if catalog else "Weekly source developments"
        ),
        "overview": [overview, impacts],
        "topics": summaries,
        "checks": checks,
    }
    result.update(
        version=6, mode="source-grounded-weekly", headline=plan["headline"], plan=plan
    )
    for topic in result["topics"]:
        topic["headline"] = next(
            t["headline"] for t in summaries if t["topic_id"] == topic["id"]
        )
    return result


def validate_edition(value):
    expected = edition(
        value["input"], value.get("published_at"), value.get("revised_at")
    )
    if value != expected:
        raise ValueError("Weekly fallback differs from its frozen source evidence")
    return value
