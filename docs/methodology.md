# Methodology

PARALLAX separates intelligence collection, private platform verification, editorial evidence selection and public publication. The intent is to preserve provenance and avoid unsupported intelligence claims while keeping the weekly observatory useful.

## Sources and scope

| Source | Role |
| --- | --- |
| CISA KEV and advisories | Known exploited vulnerability catalog additions and source-attributed public advisories |
| CIRCL OSINT | Bounded public intelligence sample; eligible normalized observations |
| MITRE ATT&CK® TAXII | Versioned catalog entities and explicit documented relationships, not daily attack telemetry |
| SANS ISC, Cisco Talos, Google Threat Intelligence, CERT-EU and UK NCSC | Bounded official RSS research/advisory metadata for public editorial coverage |

The research feeds are separate from private MISP/OpenCTI imports. Catalog additions, source publication/modification dates, first collection and incident dates are different clocks. CISA advisory counts are coverage observations, not a representative measure of global attacks. The site reports source health, collection dates and source-linked records.

Research projection retains titles, attribution, original HTTPS article links and short complete introductory sentences from the official RSS descriptions. It excludes full article bodies, embedded media, article scraping and promotional entries. For source rules and exact hosts/paths see [research.py](../src/ti_brief/research.py). Source terms remain attached to the material: [SANS policy](https://isc.sans.edu/linkback.html) / [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/), [Cisco terms](https://www.cisco.com/c/en/us/about/legal/terms-conditions.html), [Google terms](https://policies.google.com/terms), [CERT-EU legal notice](https://www.cert.europa.eu/legal-notice), [UK NCSC terms](https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions) and [MITRE terms](https://attack.mitre.org/resources/terms-of-use/). The website retains source and license disclosures. Do not assume the project relicenses third-party source material; reassess rights before expanding collection or reuse.

## Private intelligence and correlation

CISA KEV and bounded CIRCL records are normalized and written into deterministic, organization-only private MISP events (`published=false`, `to_ids=false`). The official MISP connector handles indicators/observables and a narrow native OpenCTI API bridge handles standalone CVEs. The pipeline verifies the expected value/pattern and MISP event UUID in OpenCTI before acknowledging successful integration. It never treats broad search candidates or container health as proof of source synchronization.

Private reports use exact evidence IDs and versions in a saved snapshot. Changed or expired evidence requires a new preparation. Excerpt selection accepts only approved complete source text; the LLM does not invent attribution or relationships, execute tools or receive credentials. Unsupported private inference returns a marked degraded report and leaves work queued. Platform failures also leave unfinished work unacknowledged.

## STIX and TAXII

The optional STIX 2.1/TAXII 2.1 integration uses the pinned OASIS parser and TAXII client models. The public MITRE origin is `https://attack-taxii.mitre.org/taxii2/`, API root `/api/v21/` and the Enterprise collection `x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019`. A bounded knowledge-base import is intentionally incomplete.

### Original objects and versions

- Preserve original JSON per source, ID and normalized version; identical payloads deduplicate, conflicting same-version payloads fail closed.
- Validate known STIX types and timestamps. Preserve custom extensions; unsupported types remain opaque rather than acquiring new semantics.
- Retain documented relationship IDs, endpoints, direction, markings, dates and original report references. Missing dependency objects remain unresolved; no relationship is inferred from matching names or from IOCs.
- Retain revoked/deprecated history locally, but exclude inactive objects and dangling edges from the public view.

SQLite state lives under ignored `data/stix/`. Local bundle imports have a separate namespace and cannot masquerade as the trusted MITRE source. A narrow optional OpenCTI catalog bridge reads back exact source identities and relationship endpoints before checkpointing; it is not a full STIX lifecycle importer.

### Bounded incremental collection

Definitions, entities/observables and relationships use separate checkpoints. The accepted page and continuation token commit atomically; a failed parse or write leaves that page unacknowledged. The completed `added_after` high-water mark advances from validated TAXII date-added headers only after traversal completes, with overlap and version deduplication for safe replay. Changed filters/discovered release sets restart bounded traversal, and expired continuation tokens resume from the last completed watermark.

Transport uses GET-only HTTPS, TLS verification, origin pinning, bounded responses/requests and no redirects. Private feed credentials are never sent to the public MITRE origin. Retry/continuation bounds, persistent rate budget and configurable page sizes are defined in [taxii.py](../src/ti_brief/taxii.py) and [sync_taxii.py](../scripts/sync_taxii.py). Long deferrals resume later; checks never dereference IOC URLs.

### Public eligibility

Only the original MITRE Enterprise source qualifies for catalog projection. Permissive marking/license resolution and active eligible endpoints are required. Unknown, restricted or granular markings, private namespaces, raw bundles and OpenCTI IDs are withheld. The project projects named ATT&CK techniques, groups, malware and tools with exact external identities and bounded explicit relationships. The projection never assigns new attribution.

## Weekly briefing

Daily collection refreshes news, search, vulnerabilities, source health and statistics before editorial composition. The active weekly workflow uses completed seven-day UTC windows; daily private reports are not promoted as new public articles. Accepted evidence windows cannot overlap and the same edition cannot be published twice. Quiet or failed runs preserve the last accepted article.

An editorial evidence package is built from independently sanitized public inputs. Exact report URLs, CVE identities and verified Microsoft release identities support grouping; unrelated stories and differing publisher counts remain distinct. Source health, event versus reporting date, measured substantive content changes and cutoff time constrain the selection. Title-only notices cannot become new finished briefs, and a timestamp-only change does not reopen previously covered material.

Automatic factual composition first reuses reviewed plans or supported bounded synthesis. A verified source-grounded digest can supply a weekly edition if novel prose remains unapproved. Historical edition formats are kept readable and their original validators remain frozen for archive compatibility.

## Model grounding and independent review

The optional Ollama writer receives sanitized evidence, not the raw lab state, and drafts private prose. An explicitly configured budget-guarded hosted writer is also supported. A draft is distinct from a publishable plan. Validation checks evidence IDs, source relevance, numbers, qualifiers, chronology, grouping and field shapes; matching words and a valid citation are not a general semantic proof.

Novel unrestricted prose remains private until independently source-reviewed. The registry [editorial_approvals.json](../src/ti_brief/editorial_approvals.json) binds exact evidence and plan digests, claim hashes, review rationales and supporting source spans. The writer cannot create its own approval receipt. Every actual claim needs support, including negation, uncertainty, dates, attribution and editorial conclusions. Draft/cache files stay in ignored `data/editorial/`; a source-grounded fallback should not be labeled as model-generated success.

## Publication boundary

The [public exporter](../scripts/export_publication.py) collects from fixed approved original sources independently of the private platform APIs or raw reports. CIRCL projection requires permissive public markings and excludes private distribution, conflicting restrictions and sharing groups. Indicators must pass public-host/address, field and marking checks; credentials, private infrastructure, unapproved links, comments and raw source payloads are excluded. Text heuristics supplement the source allowlist and explicit projection, not a universal data-loss prevention guarantee.

The executable [snapshot validator](../src/ti_brief/publication.py) is the authoritative public schema (version 7 at the time of consolidation; versions 1–6 remain readable). It rejects unknown fields, invalid timestamps, source inconsistencies, ineligible STIX objects and unsupported evidence. Synthetic fixtures are accepted only by the explicitly labeled demo. Source health, collection/export timestamps, observations, news, reviewed editions, retained historical reports and permitted STIX relationships are validated independently.

The [publisher](../src/ti_brief/publish.py) only writes one validated `snapshot.json` to the isolated `intel-data` branch. It does not upload the working tree, private databases, credentials or model drafts. GitHub Pages checks out the public branch, validates it again, and copies only allowed website assets to the build. The static dashboard needs no private service or model at read time. An upload and a deployment are separate events.

The public site contains weekly and daily views, searchable defanged indicators, vulnerability trends and a documented STIX relationship explorer. Relationship edges retain source and target semantics; catalog context does not establish collected-observation attribution. The archive preserves accepted weekly editions and their evidence. The KEV trend measures catalog additions, not attacks.

## Validation and limitations

Reported November 2026 acceptance evidence includes:

- 41 source observations with exact-value/pattern and MISP provenance read-back.
- 220 original STIX objects from a bounded TAXII pilot, with incremental resume and marking-gated projection.
- A three-object catalog bridge replay with zero additional writes.
- Successful real private staged reporting, with rejected CPU prose drafts retained privately instead of bypassing the gate.
- Source validation and HTTPS Pages deployment, plus Python, Node and responsive browser regression checks.

These are historical results, not current live collection counts or proof of production-scale operation. Feed/corpus coverage is bounded, source assertions are not independently proven ground truth, and the mechanical gates do not establish correctness of unrestricted natural-language claims. See [operations](operations.md) for reproducible checks and the [original dated records](https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary/tree/8ffb4b9485cf298468b2eb252f8092709f90b2cc/docs) for detailed evidence, earlier editorial comparisons and implementation history.
