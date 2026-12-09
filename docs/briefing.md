# Briefing, grounding, and chronology

## Weekly publication

Daily collection refreshes the Latest Intelligence feed, search, vulnerability register, source health and statistics. The active public workflow in `executive.py` produces **weekly editions only**. It never promotes new private daily batches or creates interim articles. Historical batch and version-1/2/3 editions retain their original validators. The public archive lists previous weekly snapshots only.

The completed seven-day UTC window defaults to Monday 08:00 through the following Monday 08:00, half-open `[start, end)`. Configure `TI_WEEKLY_DAY` (Monday=0) and `TI_WEEKLY_HOUR_UTC`; the existing daily timer runs the next collection after that boundary. No additional service is needed. The first run may publish the latest completed window late, with its real publication time. It does not manufacture missed historical weeks. Accepted windows cannot overlap, and the same window ID cannot be published twice. A quiet or failed run retains the last accepted article.

The front page shows **Weekly Brief** and one compact period. It has no header collection timestamp. The lead and supporting evidence precede a compact horizontal radar strip (stacked on mobile). Exact evidence cutoff, original publication time, source publication/modification and any explicit revision time remain in the JSON and archive. A publication date is not an incident date.

## Automatic factual editions (version 4)

`TI_WEEKLY_COMPOSITION=factual` is the default selection mode. It first selects existing reviewed plans or supported bounded synthesis; version-6 verified digests provide a publication fallback when a prose draft remains unapproved. Version-4 title-only notices are retained as a historical format and cannot be newly published through this mode. The version-4 renderer uses explicitly attributed source titles for unrecognized stories. Exact source-specific Microsoft update sentence patterns preserve publisher totals, units and critical/RCE subset relationships; differing publisher counts remain separate. CISA catalog statements describe catalog membership and addition dates only. Truncated excerpts ending in a colon cannot drive the weekly selection, but remain searchable in the daily feed.

The validator recomputes the entire edition from its frozen, validated source package. Changed text, quantities, evidence IDs or extra fields are rejected. This verifies faithful rendering, not the truth of a publisher's assertion. Version-4 rendering is frozen for historical validation; future rendering changes require a new edition version. Existing reviewed version-3 editions remain intact.

Set `TI_WEEKLY_COMPOSITION=reviewed` only to restore the optional prose workflow below. A stronger hosted model could improve drafts, but neither additional RAM nor a model change replaces factual validation. No OpenAI API calls are enabled by this change.

Weekly headings use the edition’s release week (for example, **Dec 7–14 2026**). The completed evidence window remains in expanded Supporting evidence; a release-week label never shifts source dates into the future.

If new prose awaits review, a version-6 source-grounded digest supplies the weekly edition. Its counts, product names, descriptions, attribution and guidance are rebuilt from frozen public evidence; it cannot accept model sentences. Existing attempt receipts still prevent another hosted request. The cache loader validates every accepted edition format, so this fallback can actually publish in reviewed mode. A manual review can still provide a richer executive edition, as it did for December 7. Historical versions and their receipts remain unchanged.

Previously covered source URLs require measured substantive change to reenter a weekly brief. An RSS timestamp change with the same excerpt does not qualify.

Daily collection publishes fresh news, trends, statistics, vulnerability data and search **before** weekly composition. `export_publication.py --publish --data-only` retains frozen weekly editions. After composition, `--publish-prepared --only-new-weekly` publishes again only when an edition actually changed. A failed or withheld draft therefore cannot stop daily updates or create daily archive entries.

## Executive voice and source balance

The homepage presents a compact situation brief: what changed, what it affects, and what to check. Future writer instructions cover selected developments and supported effects across the week rather than promoting one lead story. Existing approved facts and immutable edition evidence are preserved; layout changes do not approve new claims.

Automatic composition first reuses an independently reviewed, evidence-identical executive plan when available. Version 5 adds a bounded executive synthesis for recognized Microsoft release facts: a takeaway headline, the concentration of critical code execution issues, and clearly editorial implications for inventory and rollout. Its majority claim requires checked source quantities, not keyword matching. Every sentence and citation is recomputed; negated, unfamiliar or insufficient evidence cannot unlock that analysis. Historical version 4 remains unchanged. Other story types enter private drafting and await source review. A source-grounded weekly digest keeps publication moving without approving those drafts. This is not a general semantic verifier.

The Latest Intelligence opening six cards balance recent publishers and avoid repeating CISA title families when alternatives exist. Recent research can lead ahead of product-advisory batches; older research cannot displace fresh advisories just to fill a quota. Reports are reordered, never silently removed or merged. All remain available through More Intelligence and search. CISA is an advisory source, not a representative sample of the entire threat landscape.

## Evidence preparation

Only independently sanitized public projections enter editorial selection. Up to three distinct developments, four research records, 36 relevant catalog observations and eight explicitly referenced ATT&CK objects are retained. Firsthand incident/telemetry reporting, concrete consequences, measured changes and useful source detail precede simple recency. A familiar CVE phrase alone provides no priority. Marketing and event promotions do not qualify. New version-2 executive packets reserve up to six independent KEV additions alongside up to two reporting developments. Selected news no longer filters unrelated KEVs out of the brief. Catalog-only packets can propose a concise exposure briefing, but new prose still requires its own source-bound review. Version-1 packets and approved historical editions keep their original selection rules.

Exact report URLs and explicit matching CVE subjects support grouping. Microsoft Patch Tuesday reports can share a verified month/year release identity, retaining both publishers and their separate totals. Shared actor, vendor or technique names never establish a common campaign. Only healthy sources can trigger a new edition. Old material requires both an in-window source modification and a measured substantive change; a new collection clock is insufficient. Content modified after cutoff is excluded rather than reconstructed as an earlier version.

Reviewed structured fact notes in `editorial_approvals.json` can clarify exact source versions before inference. They carry source-content digests, dated qualifications and hashed evidence spans. Unknown or changed sources use their original bounded, untrusted excerpts. Current reviewed notes use named fact/qualification slots rather than imperative editorial comments that the small model might copy into prose. Legacy note lists remain readable. Notes are evidence preparation, not prewritten sentence options. Source assertions are not independently proven ground truth.

## Natural composition and independent review

The existing CPU-only Ollama receives selected evidence and writes a short headline, two cohesive overview paragraphs (target 120–180 words, with no minimum word count), and one concise radar sentence per development. The writer returns plain paragraph strings and compact radar prose; it does not juggle per-sentence citation enums while drafting. This draft document is deliberately incompatible with the publishable plan schema. A separate review annotates each sentence with its actual supporting sources before the existing mechanical and approval gates. No guessed or blanket citations are assigned automatically. The schema does not enumerate approved sentences. The writer leads with one consequential finding, explains its documented consequence and gives secondary developments less space or leaves them to the radar. It does not manufacture a theme or give every source equal overview coverage. The prompt distinguishes attempts from compromise, publication from incident timing and assessed attribution from certainty without turning the article into a methodology discussion. No paid API, extra model, package or service is required.

Mechanical checks reject unknown identifiers, unsupported numbers/scales, unrelated citations, extra fields, missing developments, long copied passages, repeated wording and generic filler. These are **not semantic entailment**. A valid evidence ID, word overlap or another model's approval cannot verify arbitrary English.

Novel prose therefore stays in ignored `data/editorial/review/` until explicit source review is recorded in the repository-owned registry. The writer cannot modify that registry. A receipt binds the exact plan and semantic evidence digest, each claim's text hash, review rationale and hashed source spans. Every cited source must have reviewed support. Review covers chronology, attribution, negation, uncertainty and interpretive conclusions as well as identifiers. The model cannot approve its own output. A reviewer must assess each actual claim; copying citations into a receipt is not an adequate review.

Origins are honest: `ollama-reviewed` means unchanged reviewed model wording with separately checked citation annotations; `ollama-edited-reviewed` means a model proposal was revised and source-reviewed; `deterministic-fallback` means an explicitly reviewed editorial plan. Codex-assisted review is labeled as such, not as user or human approval. No receipt is generated automatically by the scheduler.

This conservative design limits fully unattended publication of **novel unrestricted analysis**: daily intelligence collection is automatic, but new free-form prose may need editorial review. An evidence-identical reviewed plan can be reused without inference as a readable fallback. If no acceptable reviewed prose exists, a reproducible version-6 weekly digest can publish verified source findings. It never approves or republishes the unreviewed draft. The last edition is retained when no eligible evidence exists or validation fails.

See the [same-evidence before/after comparison](editorial-comparison.md) for the current concise edition and the observed model limitations.

## Scheduled operation

```sh
PYTHONPATH=src python3 scripts/export_publication.py
PYTHONPATH=src python3 scripts/compose_brief.py --editorial
PYTHONPATH=src python3 scripts/export_publication.py --publish-prepared
```

Collection prepares the sanitized snapshot; composition skips already accepted windows, reuses reviewed plans and avoids repeated inference for an unchanged pending proposal. Explicit `--retry-draft` permits a deliberate retry. The model retains two threads, a 4,096-token context, bounded output, `keep_alive=0` and the 3,500 MiB available-memory guard. Failures log retention rather than publishing invented fallbacks. A prepared snapshot expires after 24 hours. Publication never recollects evidence between composition and commit. Checkpoints advance only after the data commit succeeds; a separate hosting-dispatch failure is reported.

An operator-requested correction can use `compose_brief.py --editorial --revise-latest` followed by `export_publication.py --publish-prepared --revise-latest`. This exceptional path uses the latest weekly's frozen source evidence, preserves its ID and original publication date, and records `revised_at`. Routine scheduled runs cannot revise accepted articles. Prior data commits retain earlier text; the archive does not add a duplicate week.

## Historical November 12 diagnosis and correction

Both inspected CPU Ollama runs completed; the observed rejection was validation-related, not an assumed resource failure. One overview used story identifiers instead of required fact identifiers. Another attached lead IDs but failed the previous complete-sentence wording check. The old gate protected factual claims but prevented free paraphrase. Historical validators remain unchanged; version-3 editions use the new review-bound path.

Two new free-form trials were also withheld: the first lost an attribution qualification and copied source lists; the structured-note retry repeated wording and mischaracterized SSH password observations. The corrected 225-word November 2–9 briefing was edited and reviewed claim by claim. It is **not evidence that the small local model autonomously passed semantic verification**. The accepted source excerpts and model proposals remain separate from the final reviewed prose.

## Preserved batch evidence contract

The excerpt layer and narrative layer are separate. `report.py` still accepts only complete approved source excerpts bound to the exact record ID. `topics.py` groups evidence before selecting up to four topics/eight observations. Each CVE is a separate topic. Only the exact original CIRCL event URL groups indicators; names, broad categories, and shared feed URLs cannot create a relationship. Conflicting event headlines are withheld from narrative and retain reviewable technical evidence.

`narrative.py` builds a small typed fact ledger from those observations. Facts cover original KEV membership, recognized vulnerability-class descriptions, the source-reported event subject, documented evidence types, chronology, and original recommendations. KEV membership supports CISA's exploitation assessment, not a claim of current attacks or local exposure. Source headlines remain attributed assertions. Unrecognized vulnerability classes receive no invented paraphrase. ATT&CK catalog names never create an incident relationship.

The existing local model chooses and orders permitted factual formulations into an overview and topic summaries/significance. This is intentionally constrained composition: it can paraphrase using reviewed formulations, but cannot publish arbitrary analysis that software cannot reliably verify. The independent validator requires complete topic/claim coverage, exact fact-to-text binding, correct supporting IDs and headlines, and unchanged freshness. Duplicate/unknown claims, fabricated numbers/CVEs/actors/mitigations, extra fields, and unsupported prose fail. Matching a valid evidence ID is insufficient. Instruction-like source fields and conflicting titles withhold that topic from model input and narrative.

The public exporter recomputes the ledger from independently recollected source versions, checks the original batch digest and excerpt selections, reprojects all observations, and validates the candidate narrative again. The narrative binds its generation window and complete observation input by a separate digest. No private platform context or arbitrary generated text is copied. The static build repeats validation. Schema 3 retains schemas 1/2 as readable input; older public editions receive deterministic topic presentations without changing original report dates. An optional one-edition Ollama cache records its separate composition time.

There is no general-purpose semantic verifier or claim that source assertions are true. The protection is a narrow publishable claim language plus original-source provenance. If a model call fails or returns unsupported prose, that draft is discarded and the fact-cited deterministic fallback is used; it never becomes a public review draft. Failed exact-excerpt inference retains the existing degraded-report/retry behavior. Unknown source claims are not upgraded to verified analysis.

## Time and selection

The preserved private-batch and version-1 editorial reporting window is previous UTC midnight through generation, inclusive. Current public editions use the completed weekly window above; historical version-2 editions retain their original windows. Trend analysis uses seven or thirty UTC calendar days, independently of publication eligibility. Dates remain visible in expanded evidence.

| Classification | Required evidence |
| --- | --- |
| Catalog addition | Original KEV `dateAdded` falls in the window |
| New publication | Original source publication falls in the window |
| Source updated | Source modification **and** locally recorded substantive content change fall in the window |
| Newly collected · historical | First collection is in the window; known source publication/modification is older |
| Historical context | Known source dates are older; collection is earlier or unknown |
| Publication date unavailable | No usable source publication/modification date |

Local collection is never an attack occurrence. CIRCL publish timestamps describe the feed event publication, not necessarily the underlying campaign's age. Source modification clocks alone cannot prove a meaningful update. Editorial content fingerprints exclude publication/modification/occurrence clocks; changing only those clocks keeps the report checkpoint while the original source version continues through MISP/OpenCTI synchronization. Existing databases migrate conservatively: missing past substantive-change evidence is not reconstructed.

The selector scans at most 500 pending records, ranks actual source freshness before historical material, reserves one observation per selected topic, then fills remaining slots with their evidence. This bounded sample is not complete feed coverage. Quiet editions explicitly report no supported selected development; historical backlog remains labeled as context, never breaking activity. STIX/TAXII context stays available separately; only original supported relationships are shown, without attaching techniques/actors to a brief by name matching.

## Operations

When public publication is disabled, private staged reporting runs excerpt and batch-narrative calls while this project's containers are paused. The publication-enabled sequence is described above and performs editorial inference after resident-profile restoration. Both calls reuse the existing model, two CPU threads, a 4,096-token context, bounded output, and `keep_alive=0`. `TI_NARRATIVE_ENABLED=false` skips only narrative inference. No extra service or model is installed.

To retrofit an accepted legacy batch report:

```sh
PYTHONPATH=src python3 scripts/compose_brief.py
PYTHONPATH=src python3 scripts/export_publication.py --publish
```

The one-edition cache lives in ignored `data/narrative/`. A changed input digest rejects a stale cache and falls back safely. The exporter never calls Ollama. Original report dates and accepted history remain intact.


## Preserved illustration artifacts

The compact dashboard no longer displays weekly story artwork. Existing schema-7 artifacts remain validated for historical integrity. The implementation below describes that retained format.

`artwork.py` selects a versioned original vector composition from the final approved headline, then its first supported lead sentence. It never changes reporting text or feeds. Five narrow subjects are supported (LLM hijacking, ransomware, phishing, exploitation, botnets); unrecognized subjects omit the image. The November 2–9 example uses cloud/AI, access-key and rising-cost linework, not a numerical statistic. These are original code-drawn compositions; no reference bitmap, external artwork or image service is published.

A direct trial with the existing CPU `llama3.2:latest` model reached its 800-token output bound (`done_reason=length`) and failed SVG parsing. The production workflow therefore uses the requested deterministic library fallback and spends no extra inference time on daily runs. The rejected proposal stays private under `work/functionality/` on the VM. It is not claimed as accepted model artwork.

Schema 7 adds optional illustration history. A cached artifact binds edition ID, exact approved-lead/evidence digest, style version, subject, deterministic alternative text, canonical SVG and SHA-256. Repeated daily exports reuse it; a new weekly edition gets its own artifact. Earlier illustrations remain with earlier weekly editions. An explicit lead revision changes the binding. Style version 1 is frozen; future drawing changes must use a new version to preserve old artifacts. Unsupported subjects or invalid new generation omit the image without withholding the brief.

SVG validation permits only a fixed viewport, a small geometry-only element/attribute list and the existing cream/orange/charcoal palette. It rejects text, scripts, handlers, references, external resources, namespaces on elements, CSS, entities, declarations and active embedded content. Bounds are 12 KB, 64 nodes, 2,000 characters per geometry field, 500 numeric path values and finite coordinates within ±4096. Public validation also requires exact reproduction from the bound original composition. The builder writes validated bytes to digest-named static SVG assets. The dashboard does not render these retained story assets.

## Optional hosted drafting

`TI_EDITORIAL_PROVIDER=ollama` remains the default. Set `TI_EDITORIAL_PROVIDER=openai` only after configuring `OPENAI_API_KEY` privately in the VM environment; `OPENAI_MODEL` defaults to `gpt-6.1-sol`. Never put keys in GitHub Pages, source files, public snapshots or chat. The hosted writer uses the Responses API with `store=false`, no tools, a 32,000-byte message limit and 2,000 maximum output tokens. Only the independently sanitized public editorial packet is sent, not MISP/OpenCTI databases. The request uses the fixed official endpoint and existing no-redirect HTTP transport.

An attempt receipt is saved privately before each hosted request. One attempt per weekly window is allowed automatically, including failed/timeout requests. `--retry-draft` explicitly permits another attempt and can incur another charge. No automatic POST retries or paid checking pass are configured. These bounds reduce accidental usage; they are not a dollar budget or guarantee that usage is free. API billing is separate from ChatGPT and any eligible promotional credits. [Official pricing](https://developers.openai.com/api/docs/pricing).

Hosted and local writers both produce private, unreviewed drafts. Neither can create an approval receipt. Source review remains necessary for arbitrary prose. A stronger provider improves the drafting candidate, not the publication trust boundary. Daily publication continues if drafting fails or awaits review; the front page indicates when the next completed weekly window has no published brief.

## Explicit corrections

`export_publication.py --publish-prepared --apply-reviewed-revisions` can correct stored weekly prose using repository-owned, evidence-identical reviews. It preserves each edition’s ID, frozen source input, reporting window and original publication timestamp, adding a revision timestamp. It does not silently rewrite history during daily collection. Both November 16–23 and November 23–30 title-only notices were corrected this way on December 2.

### Data-sharing token incentives

OpenAI offers complimentary daily tokens to eligible organizations that opt in to share API inputs and outputs. Eligibility must be visible in the account’s data-sharing settings. Current published quotas differ by plan/model group, require a positive balance, reset daily at 00:00 UTC and bill over-limit requests. [Official offer and eligible models](https://help.openai.com/en/articles/10306912-sharing-feedback-evaluation-and-fine-tuning-data-and-api-inputs-and-outputs-with-openai). The prepared writer defaults to `gpt-6.1-sol`, which is on the published eligible-model list as checked December 2, 2026; this does not establish your account’s enrollment or guarantee that a particular request will be free. Confirm request/API-route eligibility and incentive usage in the Usage dashboard before relying on coverage. No data-sharing controls are changed by this repository, and `store=false` is not an account-level opt-out from voluntary sharing. Sharing is an owner-controlled choice involving model improvement/training, and source rights still apply. Private MISP/OpenCTI data is never part of the public writer packet.

### Hosted writer budget and a private first draft

Before generation the writer calls OpenAI’s input-token counting endpoint with the same model, input and structured format (and reasoning setting where present). It refuses inputs above 8,000 tokens, caps all generated output—including reasoning—at 2,000 tokens and uses low reasoning effort for GPT-6.1 Sol. It reserves counted input plus the full output allowance in a private UTC-day ledger before making the generation request. Failed requests keep the reservation. `OPENAI_DAILY_TOKEN_LIMIT` defaults to 20,000 and can only reduce that ceiling. The deployed lab uses 10,000. Concurrent reservations are protected by a file lock; invalid ledgers fail closed. The existing once-per-week attempt receipt remains in effect. [Token counting](https://developers.openai.com/api/docs/guides/token-counting).

This budget covers only calls through this deployment. It does not inspect other projects or the organization’s remaining complimentary allowance, does not establish sharing enrollment and cannot guarantee a zero-dollar API bill. Counter failures block generation. No automatic retry or paid evaluator loop is enabled.

`compose_brief.py --editorial --draft-only --cache-dir data/editorial` prepares a private candidate from the latest accepted weekly evidence even when an approved edition already exists. It never changes that edition or its accepted cache. Existing attempt/proposal receipts prevent repeated calls; `--retry-draft` explicitly permits another attempt but still observes the daily reservation limit. The first live test is limited to one generation request. Review still decides whether generated prose is suitable for publication.
