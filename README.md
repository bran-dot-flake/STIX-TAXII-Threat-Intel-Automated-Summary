<img src="website/assets/parallax-mark.svg" alt="PARALLAX orbital mark" width="65" />

# PARALLAX — Intelligence Observatory

![Threat Intelligence](https://img.shields.io/badge/Security-Threat_Intelligence-2A475E) ![STIX/TAXII](https://img.shields.io/badge/STIX_2.1-TAXII_2.1-6f42c1) ![Platforms](https://img.shields.io/badge/Platforms-MISP_%26_OpenCTI-0078D4) ![Python](https://img.shields.io/badge/Python-Automation-3776AB)

*Building an automated cyber threat intelligence pipeline that collects and correlates intelligence, produces a source-backed weekly briefing, and publishes the results to a public dashboard.*

by: Brandon Chaney

[**View the live observatory**](https://cti.brandonchaney.dev/)

## Overview

Cyber threat intelligence (CTI) helps security teams understand the threats and vulnerabilities that may affect their organizations. The information needed to do this is often spread across vulnerability catalogs, security research, advisories, and indicator feeds. An analyst must bring those sources together, determine what the information actually supports, and communicate the findings in a way that others can use.

I developed PARALLAX to automate parts of that process. The project consists of a private intelligence lab for collecting and correlating data using MISP and OpenCTI, and a public observatory that presents daily intelligence and a weekly summary of security developments.

Automating collection and reporting introduces two problems: how do I prevent private intelligence from reaching a public website, and how do I ensure that an AI-generated summary does not introduce claims that the original sources cannot support? I designed the pipeline around these two requirements.

## Objectives

- [x] Collect and normalize intelligence from multiple public sources
- [x] Integrate MISP and OpenCTI and verify the synchronization of intelligence
- [x] Collect and preserve STIX objects and relationships through TAXII
- [x] Automate the creation of a weekly, source-backed intelligence briefing
- [x] Separate private intelligence from public data and validate what gets published

## Intelligence Sources

### Where does the information come from?

Different intelligence sources serve different purposes. A vulnerability catalog tells an analyst which vulnerabilities are known to have been exploited, while a research report may explain how a threat operates. Indicators of compromise (IOCs), such as suspicious domains or IP addresses, can help an analyst investigate activity in their own environment.

PARALLAX brings together the following eight sources.

| Source | Intelligence provided |
| --- | --- |
| CISA | Known Exploited Vulnerabilities (KEV) catalog and security advisories |
| CIRCL OSINT | A bounded sample of publicly shared threat indicators and associated intelligence |
| MITRE ATT&CK® | A catalog of adversary techniques, groups, malware, tools, and their documented relationships |
| SANS Internet Storm Center | Security research and observations of emerging threats |
| Cisco Talos | Threat research, malware analysis, and vulnerability reporting |
| Google Threat Intelligence | Research into threats, campaigns, and adversary activity |
| CERT-EU | Security advisories and reporting |
| UK National Cyber Security Centre (NCSC) | Public security advisories and alerts |

A new entry in the CISA KEV catalog, for example, tells me that exploitation of a vulnerability is known to have occurred. It does not tell me how many attacks took place that week or whether my own organization was affected. Similarly, MITRE ATT&CK provides context about documented adversary behavior rather than a live feed of new incidents.

I retain the source, publication dates, collection dates, and available original references so that each record can be understood in the context in which it was published. Research feeds are used for public editorial coverage; they are not all imported into the private MISP/OpenCTI lab.

## Architecture

<p align="center">
  <img src="docs/images/architecture.svg" alt="Public sources feed an exporter that sends a validated snapshot to GitHub Actions and the PARALLAX website. MISP, OpenCTI and the STIX store remain in a private lab, with only eligible ATT&CK catalog context crossing the boundary." />
  <br/>
  <em>The private intelligence lab and the separate public publication pipeline.</em>
</p>

I separated the project into two paths. The private lab allows me to experiment with intelligence platforms and investigate relationships, while the public path allows readers to access a limited, sanitized representation of publicly available intelligence.

1. **Collect and correlate (private).** CISA KEV and a bounded sample of CIRCL OSINT records are normalized into MISP events. Indicators are synchronized into OpenCTI, and standalone vulnerabilities are handled by a separate CVE bridge.
2. **Collect and prepare (public).** The exporter independently collects from approved original sources, rather than exporting the contents of MISP or OpenCTI. It also incorporates eligible MITRE ATT&CK catalog context collected in the lab.
3. **Validate and publish.** The exporter filters the data and writes a validated `snapshot.json` to the isolated `intel-data` branch on GitHub. GitHub Actions validates it again, builds the observatory, and deploys it to GitHub Pages.

The public site does not connect to either intelligence platform. Even with the lab offline, a reader can still use the most recently published snapshot.

### What do MISP and OpenCTI do?

[MISP](https://www.misp-project.org/) is a platform for storing, organizing, and sharing threat intelligence. In this project, I use MISP to turn incoming intelligence into structured events with attributes and source references. Imported events remain private to the lab organization.

[OpenCTI](https://www.opencti.io/) represents intelligence as a knowledge graph: entities such as vulnerabilities, indicators, threat actors, and malware can be connected through relationships. I use the MISP connector to synchronize supported indicators and observables into OpenCTI, alongside a narrower bridge for CVEs (Common Vulnerabilities and Exposures).

For example, when the CISA catalog identifies an exploited CVE, the pipeline represents that vulnerability in MISP and carries its identity and provenance into OpenCTI. I then read back the expected values or patterns and the originating MISP event identity. A successful API request alone does not establish that the intended intelligence is represented correctly.

### How do STIX and TAXII fit into the project?

[STIX (Structured Threat Information Expression)](https://oasis-open.github.io/cti-documentation/stix/intro.html) defines a common way to describe threat intelligence as objects and relationships. [TAXII (Trusted Automated Exchange of Intelligence Information)](https://oasis-open.github.io/cti-documentation/taxii/intro.html) defines a protocol for exchanging that intelligence.

I added STIX 2.1/TAXII 2.1 ingestion to retrieve original MITRE ATT&CK Enterprise objects, including techniques, groups, malware, tools, and their documented relationships. The collector stores original objects and their versions locally, preserves relationship direction and source information, and uses checkpoints to resume incremental collection.

Suppose ATT&CK documents that a particular threat group uses a technique. PARALLAX can preserve and display that documented relationship. It cannot conclude that an IP address from a separate CIRCL record belongs to that group simply because both entries appear in the same system.

Only active, eligible original MITRE catalog objects and explicit relationships are projected into the public site. Private or restricted STIX data and platform-generated IDs remain local.

## Weekly Brief

### How does a week of intelligence become a readable report?

The daily collector provides individual reports, vulnerabilities, and indicators. These are useful for investigation, but reading them individually does not necessarily tell an analyst what changed over the course of a week. The weekly brief organizes related developments into a smaller set of findings with supporting evidence.

Each edition uses a completed seven-day evidence window (Monday at 08:00 UTC to the next Monday at 08:00 UTC). Related records are grouped using explicit links, CVE identifiers, and verified release identities. Publication dates and incident dates are kept distinct; two reports are not grouped simply because they have similar titles.

<p align="center">
  <img src="docs/images/weekly-brief.svg" alt="A completed week of intelligence becomes reviewed text, fixed synthesis, or a source digest, in that order. OpenAI drafts must pass review before becoming reviewed text. The selected edition is validated before publication." />
  <br/>
  <em>How a completed week of evidence becomes a published PARALLAX briefing.</em>
</p>

I designed three ways for the pipeline to produce an edition. It uses the first that applies:

| Method | When it is used |
| --- | --- |
| Reviewed text | A narrative has already been independently approved against the exact evidence in the edition. |
| Fixed synthesis | The evidence supports a predefined factual pattern that can be expressed without unrestricted interpretation. |
| Source digest | Neither of the above is available, so findings are assembled from verified source wording or attributed report titles. |

The final option allows the system to continue publishing useful intelligence without depending on a language model.

### What role does AI play?

I use OpenAI in the deployed public editorial workflow and Ollama for local inference in the private lab. The public writer receives a sanitized package of public evidence, not the contents of the intelligence platforms. It can propose a more cohesive narrative when reviewed text or a supported fixed synthesis is unavailable.

A model might correctly identify two related reports but incorrectly imply that a particular actor was responsible, or remove an important qualifier such as *suspected*. A citation alone does not establish that the source supports the resulting claim.

For this reason, unrestricted model-generated prose is held privately for claim-by-claim review. The [editorial approval registry](src/ti_brief/editorial_approvals.json) associates approved claims with the exact evidence, supporting source passages, and review rationale. The writer cannot approve its own output.

While a draft awaits approval, the verified source digest can be published instead. Validation checks that the accepted edition refers to the evidence provided and preserves relevant identities, quantities, qualifications, and chronology. Mechanical validation is not a substitute for independent source review.

Daily intelligence refreshes independently of the weekly briefing. Previous accepted editions remain in the archive; if a completed week contains no eligible evidence, the last accepted edition is retained. An edition is labeled by its release week, while the actual evidence window remains visible in its supporting evidence.

## The Observatory

The result is [PARALLAX](https://cti.brandonchaney.dev/), a static website where a reader can move from a high-level summary of the week's developments to the original intelligence behind it.

<p align="center">
  <img src="docs/images/dashboard-desktop.png" alt="PARALLAX observatory showing a weekly threat intelligence briefing, supporting source-linked evidence, related reporting, and vulnerability trends." />
  <br/>
  <em>The public observatory, presenting weekly intelligence alongside source-linked daily reporting.</em>
</p>

| Section | How a reader can use it |
| --- | --- |
| Weekly brief | Read the week's findings, inspect supporting evidence, and browse previous editions. |
| Daily intelligence | Follow individual advisories and research reports back to the issuing organizations. |
| Known exploited vulnerabilities | Search CISA KEV entries and examine changes to the catalog over time. |
| [IOC Explorer](https://cti.brandonchaney.dev/#explorer) | Filter source-linked, defanged indicators by their type and source to identify potential investigation leads. |
| [STIX relationships](https://cti.brandonchaney.dev/#graph) | Explore documented relationships between MITRE ATT&CK entities and their original sources. |

A security analyst could start with the weekly brief, follow a referenced CVE into the vulnerability list, and review the original advisory to determine whether it warrants investigation. The observatory provides intelligence to support that decision; it does not establish that a vulnerability or indicator exists in the analyst's environment.

### How does the site stay updated?

The pipeline runs on an Ubuntu lab VM using a systemd timer scheduled daily at 08:00 UTC, with up to five minutes of jitter. The Python orchestrator manages the private platform and reporting stages and attempts public publication independently, even when a private integration step fails.

The daily publication refreshes source data first. The weekly stage then publishes a new accepted edition when appropriate. GitHub Actions builds the static site from the validated public snapshot. If a source cannot be refreshed, the pipeline retains eligible previous data and reports collection freshness instead of presenting old records as newly collected intelligence.

## Security Boundaries

The decision to separate collection from publication was central to the project. MISP and OpenCTI can contain intelligence that is not suitable for public distribution, and the model may produce text that is not suitable for an intelligence report.

| Risk | Design decision |
| --- | --- |
| Publishing private intelligence | Collect public information directly from approved original sources and project only approved fields and eligible catalog context. |
| Misinterpreting restricted information | Evaluate distribution and data markings before publication; withhold restricted or uncertain material. |
| AI-generated unsupported claims | Keep unrestricted drafts private and require independent source review before publication. |
| Malicious or untrusted source content | Defang indicators, escape display content, avoid visiting indicator links, and bound network requests. |
| Exposing private infrastructure | Keep platform interfaces on VM loopback with SSH forwarding; retain credentials, databases, raw bundles, and private reports outside Git. |
| Publishing unexpected or unsupported records | Validate the snapshot against an explicit schema before upload and again before the Pages build. |

These controls restrict what the system can publish; they do not prove that every assertion made by an original source is correct. The analyst still needs to evaluate the information against their own organizational context.

## Validation

I tested the integration and publication paths in a November 2026 lab acceptance pilot. The purpose was to verify that intelligence could move through the system without losing its identity, source references, or publication restrictions.

| Test | Result |
| --- | --- |
| MISP/OpenCTI synchronization | 41 observations passed exact value/pattern and MISP provenance read-back. |
| STIX/TAXII ingestion | 220 original STIX objects were retained, with incremental resume and marking-gated public projection. |
| Catalog bridge replay | Reprocessing three objects resulted in zero additional writes. |
| Reporting and publication | Verified private staged reporting, withholding of unsupported CPU model drafts, source validation, and HTTPS GitHub Pages deployment. |

The project also includes Python, Node.js, infrastructure, and browser regression checks. These results describe a bounded lab pilot, not current intelligence totals or production capacity. Source coverage is limited, and neither synchronization nor automated validation independently establishes the truth of every report.

## Conclusion

- Intelligence needs to retain its source and context as it moves between platforms; otherwise, the meaning of a record or relationship can change.
- MISP, OpenCTI, STIX, and TAXII solve different parts of the intelligence lifecycle. Their integration makes it possible to organize and exchange structured intelligence while preserving provenance.
- A useful automated briefing must distinguish evidence from interpretation. AI can help with writing, but a plausible narrative is not a verified finding.
- Separating private analysis from public publication limits the information exposed and allows the observatory to operate independently of the intelligence lab.
- A threat intelligence pipeline should help an analyst make informed decisions, not replace their judgment.

## Skills Demonstrated

- Threat intelligence collection, normalization, and source validation
- MISP and OpenCTI integration and correlation
- STIX 2.1 object modeling, TAXII 2.1 synchronization, and relationship preservation
- Python automation, Docker Compose, and systemd scheduling
- Source-grounded AI summarization and editorial validation
- Data minimization, publication isolation, and GitHub Actions deployment

## Methodology

<details>
<summary>Technical reference: source policies, synchronization, STIX/TAXII, editorial validation, and public data contract</summary>

### Sources and scope

| Source | Role |
| --- | --- |
| CISA KEV and advisories | Known exploited vulnerability catalog additions and source-attributed public advisories |
| CIRCL OSINT | Bounded public intelligence sample; eligible normalized observations |
| MITRE ATT&CK® TAXII | Versioned catalog entities and explicit documented relationships, not daily attack telemetry |
| SANS ISC, Cisco Talos, Google Threat Intelligence, CERT-EU and UK NCSC | Bounded official RSS research/advisory metadata for public editorial coverage |

The research feeds are separate from private MISP/OpenCTI imports. Catalog additions, source publication/modification dates, first collection and incident dates are different clocks. CISA advisory counts are coverage observations, not a representative measure of global attacks. Source and collection dates stay attached to records. If a feed fails, the page identifies its last successful collection and retains eligible saved data; this is a freshness warning, not a local detection.

Research projection retains titles, attribution, original HTTPS article links and short complete introductory sentences from the official RSS descriptions. It excludes full article bodies, embedded media, article scraping and promotional entries. For source rules and exact hosts/paths see [research.py](src/ti_brief/research.py). Source terms remain attached to the material: [SANS policy](https://isc.sans.edu/linkback.html) / [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/), [Cisco terms](https://www.cisco.com/c/en/us/about/legal/terms-conditions.html), [Google terms](https://policies.google.com/terms), [CERT-EU legal notice](https://www.cert.europa.eu/legal-notice), [UK NCSC terms](https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions) and [MITRE terms](https://attack.mitre.org/resources/terms-of-use/). The website retains source and license disclosures. The current dashboard uses system fonts. Legacy Newsreader and Silkscreen assets retain their adjacent [Newsreader](website/assets/fonts/OFL-Newsreader.txt) and [Silkscreen](website/assets/fonts/OFL-Silkscreen.txt) SIL Open Font Licenses; they are not used by the active build. Do not assume the project relicenses third-party source material; reassess rights before expanding collection or reuse.

### Private intelligence and correlation

CISA KEV and bounded CIRCL records are normalized and written into deterministic, organization-only private MISP events (`published=false`, `to_ids=false`). The official MISP connector handles indicators/observables and a narrow native OpenCTI API bridge handles standalone CVEs. The pipeline verifies the expected value/pattern and MISP event UUID in OpenCTI before acknowledging successful integration. It never treats broad search candidates or container health as proof of source synchronization.

Private reports use exact evidence IDs and versions in a saved snapshot. Changed or expired evidence requires a new preparation. Excerpt selection accepts only approved complete source text; the LLM does not invent attribution or relationships, execute tools or receive credentials. Unsupported private inference returns a marked degraded report and leaves work queued. Platform failures also leave unfinished work unacknowledged.

### STIX and TAXII

The optional STIX 2.1/TAXII 2.1 integration uses the pinned OASIS parser and TAXII client models. The public MITRE origin is `https://attack-taxii.mitre.org/taxii2/`, API root `/api/v21/` and the Enterprise collection `x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019`. A bounded knowledge-base import is intentionally incomplete.

#### Original objects and versions

- Preserve original JSON per source, ID and normalized version; identical payloads deduplicate, conflicting same-version payloads fail closed.
- Validate known STIX types and timestamps. Preserve custom extensions; unsupported types remain opaque rather than acquiring new semantics.
- Retain documented relationship IDs, endpoints, direction, markings, dates and original report references. Missing dependency objects remain unresolved; no relationship is inferred from matching names or from IOCs.
- Retain revoked/deprecated history locally, but exclude inactive objects and dangling edges from the public view.

SQLite state lives under ignored `data/stix/`. Local bundle imports have a separate namespace and cannot masquerade as the trusted MITRE source. A narrow optional OpenCTI catalog bridge reads back exact source identities and relationship endpoints before checkpointing; it is not a full STIX lifecycle importer.

#### Bounded incremental collection

Definitions, entities/observables and relationships use separate checkpoints. The accepted page and continuation token commit atomically; a failed parse or write leaves that page unacknowledged. The completed `added_after` high-water mark advances from validated TAXII date-added headers only after traversal completes, with overlap and version deduplication for safe replay. Changed filters/discovered release sets restart bounded traversal, and expired continuation tokens resume from the last completed watermark.

Transport uses GET-only HTTPS, TLS verification, origin pinning, bounded responses/requests and no redirects. Private feed credentials are never sent to the public MITRE origin. Retry/continuation bounds, persistent rate budget and configurable page sizes are defined in [taxii.py](src/ti_brief/taxii.py) and [sync_taxii.py](scripts/sync_taxii.py). Long deferrals resume later; checks never dereference IOC URLs.

#### Public eligibility

Only the original MITRE Enterprise source qualifies for catalog projection. Permissive marking/license resolution and active eligible endpoints are required. Unknown, restricted or granular markings, private namespaces, raw bundles and OpenCTI IDs are withheld. The project projects named ATT&CK techniques, groups, malware and tools with exact external identities and bounded explicit relationships. The projection never assigns new attribution.

### Weekly briefing

Daily collection refreshes news, search, vulnerabilities, source health and statistics before editorial composition. The active weekly workflow uses completed seven-day UTC windows; daily private reports are not promoted as new public articles. Accepted evidence windows cannot overlap and the same edition cannot be published twice. Quiet or failed runs preserve the last accepted article.

An editorial evidence package is built from independently sanitized public inputs. Exact report URLs, CVE identities and verified Microsoft release identities support grouping; unrelated stories and differing publisher counts remain distinct. Source health, event versus reporting date, measured substantive content changes and cutoff time constrain the selection. A verified digest may use an attributed report title when the packet does not support a fuller finding; it is distinct from reviewed model analysis. A timestamp-only change does not reopen previously covered material.

Automatic factual composition first reuses reviewed plans or supported bounded synthesis. A verified source-grounded digest can supply a weekly edition if novel prose remains unapproved. Historical edition formats are kept readable and their original validators remain frozen for archive compatibility.

### Model grounding and independent review

The optional writer receives sanitized evidence, not the raw lab state, and drafts private prose. This deployment selects the OpenAI API with a **10,000-token project reservation limit per UTC day**; the repository default remains local Ollama. Requests reserve counted input tokens plus the maximum output allowance before generation. This guard does not track the organization’s other API usage or guarantee free usage. A draft is distinct from a publishable plan. Validation checks evidence IDs, source relevance, numbers, qualifiers, chronology, grouping and field shapes; matching words and a valid citation are not a general semantic proof.

Novel unrestricted prose remains private until independently source-reviewed. The registry [editorial_approvals.json](src/ti_brief/editorial_approvals.json) binds exact evidence and plan digests, claim hashes, review rationales and supporting source spans. The writer cannot create its own approval receipt. Every actual claim needs support, including negation, uncertainty, dates, attribution and editorial conclusions. One hosted attempt per weekly window is recorded before the request; an existing receipt or pending review leads to a verified source digest instead of another paid call. A failed generation keeps any existing token reservation. `--retry-draft` is an explicit override that can incur another charge. Draft/cache files stay in ignored `data/editorial/`; a source-grounded fallback is distinct from model-generated success.

### Publication boundary

The [public exporter](scripts/export_publication.py) collects from fixed approved original sources independently of the private platform APIs or raw reports. CIRCL projection requires permissive public markings and excludes private distribution, conflicting restrictions and sharing groups. Indicators must pass public-host/address, field and marking checks; credentials, private infrastructure, unapproved links, comments and raw source payloads are excluded. Text heuristics supplement the source allowlist and explicit projection, not a universal data-loss prevention guarantee.

The executable [snapshot validator](src/ti_brief/publication.py) is the authoritative public schema (version 7 at the time of consolidation; versions 1–6 remain readable). It rejects unknown fields, invalid timestamps, source inconsistencies, ineligible STIX objects and unsupported evidence. Synthetic fixtures are accepted only by the explicitly labeled demo. Source health, collection/export timestamps, observations, news, reviewed editions, retained historical reports and permitted STIX relationships are validated independently.

The [publisher](src/ti_brief/publish.py) only writes one validated `snapshot.json` to the isolated `intel-data` branch. It does not upload the working tree, private databases, credentials or model drafts. GitHub Pages checks out the public branch, validates it again, and copies only allowed website assets to the build. The static dashboard needs no private service or model at read time. An upload and a deployment are separate events.

The public site keeps the weekly brief, daily reporting, searchable defanged indicators, vulnerability trends and documented STIX relationships on one page. Methodology and source/license information open in short footer dialogs; old tool-page URLs redirect to the corresponding home view. Relationship edges retain source and target semantics; catalog context does not establish collected-observation attribution. The archive preserves accepted weekly editions and their evidence. The KEV trend measures catalog additions, not attacks.


### Additional Security and Deployment Controls

The MISP/OpenCTI lab stays private while the static observatory is public. Private interfaces bind to VM loopback and use SSH forwarding; database, cache, broker and S3 ports are not exposed in Compose.

- **Untrusted input:** feeds, platform results and model responses are untrusted. Indicators remain defanged, Markdown/HTML is escaped and malicious indicator URLs are never fetched. No active probing, blocking or notifications are performed.
- **Transport:** request and response sizes/times are bounded, TLS is verified, redirects and embedded URL credentials are rejected, and retries are limited to reads. Credentials are sent only to explicitly configured platform URLs; HTTP is limited to loopback or the isolated Compose bridge.
- **Secrets and local state:** private `.env` (mode 0600; restrict ACLs on Windows), databases, reports, logs and assessments stay outside Git. Container administrators can inspect environment secrets. Bootstrap credentials should be replaced with dedicated least-privilege API accounts through a deliberate migration.
- **Inference:** models get no API keys, host environment, file access or execution tools. The OpenAI writer receives only sanitized public evidence, with response storage disabled and request size and daily tokens capped. Unsupported private inference produces a marked degraded report; rejected novel editorial prose never self-approves. Locks prevent overlapping jobs and private report writes are atomic; the service uses umask 0077.
- **Publication isolation:** only independently verified, allowlisted original-source projections reach the public branch. Never relax marking or evidence checks to repair a missing public report; add source-specific adapters and tests. Public source assertions still require analyst review.

Raw STIX bundles, TAXII payloads, version history, cursors and private-feed metadata remain local. The source and marking restrictions are detailed above. Do not run intelligence lookup/enrichment against third-party targets without authorization.

Report vulnerabilities privately to the repository owner through GitHub's available private reporting features. Never include credentials, private reports or infrastructure addresses in public issues.

</details>

## Operations

### Offline demonstration and validation

No platforms, model, credentials or outbound publication are required for the synthetic dashboard and private reporting demo:

```sh
python3 scripts/build_dashboard.py --demo
python3 -m http.server 4173 --bind 127.0.0.1 --directory dist
# Open http://127.0.0.1:4173
PYTHONPATH=src python3 -m ti_brief.cli --demo
```

Synthetic data is explicitly labeled and rejected by the live publication validator. For the regression suite:

```sh
python3 -m venv work/check-venv
work/check-venv/bin/python -m pip install -r requirements-stix.lock
PYTHONPATH=src work/check-venv/bin/python -m unittest discover -s tests -v
node --test tests/dashboard.test.mjs tests/observatory.test.mjs
python3 scripts/check_repository.py
python3 scripts/validate.py
python3 scripts/build_dashboard.py --demo
```

In PowerShell use the Windows virtual environment Python path and set `$env:PYTHONPATH='src'`. The [CI workflow](.github/workflows/ci.yml) also checks supported Python versions, Compose, dashboard calculations and browser interactions; follow it for the development browser setup. The lab validation summarized above was a small deployment, not a production capacity test or demonstrated backup restore.

<details>
<summary>Full lab setup, scheduling, publishing and recovery procedures</summary>

Run commands from the repository root. The existing deployment uses `/home/vboxuser/Threat-Intelligence-Platform` on Ubuntu. The live collector, private `.env`, named volumes, installed Ollama model, OpenAI API key and systemd units are outside Git. Do not reinitialize a working deployment to apply a documentation or website change.

### Requirements and safe setup

- Python 3.11+; Docker Engine and Compose v2 for the full lab; a previously installed Ollama model bound to loopback for the private report step.
- Node 24 and Chrome/Playwright are development/test tools only. They are not required on the collector or public site.
- The optional STIX/TAXII stages use the pinned dependencies in [requirements-stix.lock](requirements-stix.lock).
- The measured lab was a roughly 10 GiB Ubuntu guest with three CPU threads, no swap and resource-limited containers. This is a small lab, not a production OpenCTI sizing recommendation. The combined container cap is 6,464 MiB plus a 1,024 MiB startup headroom gate; measure actual host/guest capacity and available disk before starting services.

New privileged package installation, service changes, and Docker-group membership require explicit administrative approval. Docker membership grants root-equivalent daemon access. Review package simulation before installing; do not alter unrelated packages, networking, firewall, swap, Ollama configuration or other projects.

```sh
apt-get --simulate install --no-install-recommends docker.io docker-compose-v2
# Only after administrative approval:
sudo apt-get update
sudo apt-get install --no-install-recommends docker.io docker-compose-v2
sudo systemctl enable --now docker
```

For a fresh deployment, inspect resources and generate the private configuration:

```sh
mkdir -p assessments
python3 scripts/assess.py > assessments/ubuntu.json
python3 scripts/init_env.py
python3 scripts/validate.py
docker compose --env-file .env -f deploy/compose.json --profile misp --profile opencti --profile integration config --quiet
```

The initializer refuses to overwrite `.env` and does not print secrets. Use [.env.example](.env.example) as the configuration reference; choose an existing model from `ollama list` and set `OLLAMA_MODEL`, which the private report step and daily run still require. Set `MISP_IMPORT_FROM_DATE` deliberately. The infrastructure is digest-pinned using [deploy/images.lock.json](deploy/images.lock.json); Compose parsing does not establish runtime compatibility. Never print expanded Compose configuration or credentials in shared logs.

### Platform acceptance

Start only the owned project and test each platform separately before the combined pilot. Use the same Compose file/profile and `stop` to stop pilot services; never use `down -v`. Check health, APIs, named-volume persistence, restart counts, OOM events and available host/guest memory.

```sh
python3 scripts/preflight.py misp
docker compose --env-file .env -f deploy/compose.json --profile misp pull
docker compose --env-file .env -f deploy/compose.json --profile misp up -d --no-build --wait --wait-timeout 900
PYTHONPATH=src python3 scripts/verify_platforms.py --misp --write-synthetic
PYTHONPATH=src python3 -m ti_brief.cli --sync-misp-only --max-records 2 --max-sync 8
```

Stop the owned MISP pilot before testing OpenCTI separately:

```sh
python3 scripts/preflight.py opencti
docker compose --env-file .env -f deploy/compose.json --profile opencti pull
docker compose --env-file .env -f deploy/compose.json --profile opencti up -d --no-build --wait --wait-timeout 900
PYTHONPATH=src python3 scripts/verify_platforms.py --opencti
```

The interfaces bind to VM loopback (MISP 8081, OpenCTI 8080). Use SSH forwarding from the operator's machine, substituting your authorized VM host for the existing SSH alias:

```sh
ssh -N -L 8081:127.0.0.1:8081 -L 8080:127.0.0.1:8080 spare
```

Stop the owned pilot services before the combined test, then confirm actual free resources:

```sh
python3 scripts/preflight.py misp opencti integration
docker compose --env-file .env -f deploy/compose.json --profile misp --profile opencti --profile integration pull
docker compose --env-file .env -f deploy/compose.json --profile misp --profile opencti --profile integration up -d --no-build --wait --wait-timeout 900
PYTHONPATH=src python3 -m ti_brief.cli --prepare-only --max-records 2 --sync-timeout 900
```

After a successful evidence snapshot, stop the owned platform containers before CPU inference:

```sh
PYTHONPATH=src python3 -m ti_brief.cli --render-prepared --max-records 2
```

Verify exact MISP/OpenCTI read-back, the resulting source-linked report and that Ollama unloads its model after completion. A marked fallback is a degraded run, not proof of model success. Use `scripts/monitor.py --samples 20` for resource observations; `scripts/container_diagnostics.py CONTAINER` redacts configured secrets. The separate `scripts/smoke_ollama.py` tests source/model behavior without claiming platform integration.

### Daily scheduling

After manual platform acceptance and measured resource validation, run the full job explicitly:

```sh
PYTHONPATH=src python3 scripts/daily_staged.py --manage-project
systemd-analyze verify deploy/ti-brief.service deploy/ti-brief.timer
```

The orchestrator refuses name conflicts with unowned containers and never deletes volumes. It performs optional TAXII collection, private integration and exact-excerpt reporting, restores the configured platforms, and runs enabled public publication independently in its finally hook. `TI_RESIDENT_PROFILE=misp` is the conservative default; use `all` only after a measured combined pilot. The accepted deployment uses `all`.

For a new installation only, after explicit administrative approval, install the reviewed system units. Adjust their `User`, `Group` and `WorkingDirectory` intentionally for a different machine. Do not reinstall or restart a functioning timer for a repository-only change.

```sh
sudo install -m 0644 deploy/ti-brief.service deploy/ti-brief.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ti-brief.timer
sudo systemctl start --no-block ti-brief.service
```

The timer runs daily at 08:00 UTC, with up to five minutes of jitter, and catches up missed executions. Failures retry after 15 minutes, limited to three starts per six hours. The service runs as the ordinary lab user with the approved Docker group, not as root. The timer is not installed by checkout or CI.

Read-only status checks:

```sh
systemctl list-timers ti-brief.timer
systemctl status ti-brief.service
journalctl -u ti-brief.service --since today
```

The private CLI reports exit 0 on completion, 1 on operational failure, and 2 on degraded exact-excerpt reporting. Review the private SQLite runs, redacted journals and resource samples; preserve failed records. Locks prevent overlapping private runs. A model failure or a withheld editorial draft does not establish a successful model result.

### Optional STIX/TAXII

Create a project-local environment; do not install an extra daemon or model.

```sh
python3 -m venv work/stix-venv
work/stix-venv/bin/python3 -m pip install -r requirements-stix.lock
export PYTHONPATH=src
work/stix-venv/bin/python3 scripts/sync_taxii.py --discover
work/stix-venv/bin/python3 scripts/sync_taxii.py --sync
work/stix-venv/bin/python3 scripts/sync_taxii.py --bundle tests/fixtures/mitre-taxii.sample.json --source example
```

Set `TI_TAXII_ENABLED=true` and `TI_STIX_PYTHON=work/stix-venv/bin/python3` in the existing private environment to enable bounded daily synchronization. An explicit non-MITRE HTTPS TAXII origin may use private `TAXII_USER`/`TAXII_PASSWORD` or `TAXII_TOKEN`, not both. Private bundles/feeds are never automatically eligible for public projection.

When OpenCTI is available, optionally set `TI_STIX_OPENCTI_ENABLED=true`; manual bridge test:

```sh
PYTHONPATH=src python3 scripts/sync_stix_opencti.py --max-objects 20
```

A failed sync or bridge leaves checkpoints and last accepted context intact. No new timer is necessary. See [methodology](#methodology) for STIX/TAXII eligibility and storage rules.

### Publication

Enable `TI_PUBLICATION_ENABLED=true` and set `TI_PUBLICATION_REPOSITORY` in the private environment. The same ordinary user running the timer needs existing unattended GitHub CLI authentication with the necessary repository contents-write and Actions dispatch permissions. Do not store tokens in code or shell arguments. The public repository must have Actions-based GitHub Pages enabled.

The daily orchestrator invokes these stages automatically:

```sh
PYTHONPATH=src python3 scripts/export_publication.py --publish --data-only
PYTHONPATH=src python3 scripts/compose_brief.py --editorial --cache-dir data/editorial
PYTHONPATH=src python3 scripts/export_publication.py --publish-prepared --only-new-weekly
```

These commands publish real data when authenticated; use only intentionally. `--publish --data-only` independently recollects and publishes sanitized evidence while retaining accepted editions. The editorial stage consumes the prepared snapshot; `--publish-prepared --only-new-weekly` publishes only when a weekly edition changes, and rejects a stale snapshot older than 24 hours. Running the exporter without `--publish` prepares local data without a GitHub write.

Default weekly window: Monday 08:00 UTC through the following Monday 08:00 UTC (half-open). Configure `TI_WEEKLY_DAY` and `TI_WEEKLY_HOUR_UTC` if necessary; do not add another timer.

To draft with OpenAI, set `TI_EDITORIAL_PROVIDER=openai` and `OPENAI_API_KEY` in the private `.env`; `OPENAI_MODEL` and `OPENAI_DAILY_TOKEN_LIMIT` are also configurable. The repository default is still `ollama`, so no hosted call happens unless you select it.

`TI_WEEKLY_COMPOSITION=factual` (default) asks for a draft only when neither reviewed text nor a supported synthesis applies; `reviewed` skips the fixed synthesis. `TI_NARRATIVE_ENABLED=false` skips the compose stage, including new source digests.

The publisher writes only `snapshot.json` to `intel-data` and dispatches [pages.yml](.github/workflows/pages.yml) on `main`. A failed Pages dispatch is distinct from a successful data commit. Check the [Actions runs](https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary/actions) for deployment failures. Never expose private databases or bypass validation to repair an update. The site custom domain is `cti.brandonchaney.dev`, with a DNS CNAME to `bran-dot-flake.github.io` and GitHub Pages HTTPS configuration; the Actions build does not require a committed CNAME file.

### Backup, recovery and upgrades

Back up the existing `.env`, private SQLite state/reports and consistent MISP/OpenCTI volumes to private storage. Protect matching secret material with encrypted data. A tested logical backup/restore is required for durable operation; a new `.env` is not a substitute for the existing secrets. Pause scheduling by disabling only the owned timer when authorized; stop only the project's containers to release resources. Never delete volumes or unrelated images as cleanup.

Upgrade deliberately: review upstream release notes, refresh image selectors with `scripts/lock_images.py`, resolve images, regenerate Compose, run CI and pilot against backed-up data. Do not change a healthy image simply because its tag moved.

</details>

---

[Historical development and acceptance records](https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary/tree/8ffb4b9485cf298468b2eb252f8092709f90b2cc/docs) remain available at the original commit.
