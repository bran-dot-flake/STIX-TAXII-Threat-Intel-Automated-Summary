<p align="center"><img src="website/assets/parallax-mark.svg" width="56" alt="PARALLAX orbital mark"></p>
<h1 align="center">PARALLAX</h1>
<p align="center"><strong>Intelligence Observatory</strong></p>
<p align="center"><strong>STIX/TAXII · MISP · OpenCTI · Python · OpenAI / Ollama · GitHub Pages</strong></p>
<p align="center">
  <a href="https://cti.brandonchaney.dev/">Live Observatory ↗</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#weekly-brief">Weekly brief</a> ·
  <a href="#the-observatory">Observatory</a> ·
  <a href="#methodology">Methodology</a> ·
  <a href="#operations">Operations</a>
</p>

## Overview

PARALLAX collects public threat intelligence every day and publishes it as a static site: source-linked reporting, known exploited vulnerabilities, searchable indicators and a weekly executive brief.

It was built around one question: **how do you publish intelligence automatically without leaking private data or printing claims a model made up?** The answer here is a narrow publication boundary and a rule that model-written prose is not published until it has been reviewed against its sources.

A private MISP/OpenCTI lab runs alongside the public pipeline for platform integration and correlation. Its databases and reports stay on the lab VM.

## Architecture

<p align="center"><img src="docs/images/architecture.svg" width="100%" alt="A public exporter collects eight sources and publishes one validated snapshot to GitHub, while a separate MISP and OpenCTI lab stays private."></p>

**Public path.** An exporter fetches all eight sources itself, checks markings and keeps only approved fields. It writes a single `snapshot.json` to the `intel-data` branch. GitHub Actions validates that file again, builds the site and deploys it to GitHub Pages.

**Private lab.** Python normalizes CISA Known Exploited Vulnerabilities (KEV) and a bounded CIRCL OSINT sample into source-attributed MISP events. A connector carries indicators into OpenCTI and a CVE bridge covers standalone vulnerabilities. Values and source references are read back before synchronization counts as successful.

**Catalog projection.** MITRE ATT&CK® objects collected over STIX 2.1/TAXII 2.1 are stored locally with their versions and relationships. Only eligible original ATT&CK catalog context passes from the lab side into the current public projection; platform databases, raw events and private reports remain local. No attribution is inferred from unrelated indicators.

A systemd timer runs the job daily at 08:00 UTC, with up to five minutes of jitter. If the lab VM is off or a source cannot be refreshed, the site keeps the last published data and identifies delayed collections.

## Weekly brief

<p align="center"><img src="docs/images/weekly-brief.svg" width="100%" alt="A completed week of evidence becomes reviewed text, a fixed synthesis or a source digest, is validated, then published. Model drafts wait for review."></p>

Each edition covers one completed week, Monday 08:00 UTC to Monday 08:00 UTC. Related reports are grouped by explicit CVE, report and release identities, not by similar names. The pipeline then takes the first option that applies:

1. **Reviewed text** approved for that exact evidence.
2. **Fixed synthesis** for a supported pattern.
3. **Source digest** assembled from source wording.

When neither of the first two applies, a model (OpenAI in this deployment) can draft prose. The draft is held for claim-by-claim source review, and the digest publishes in the meantime. Daily data updates independently, and earlier editions stay in the archive. The heading shows the edition’s release week: **Dec 7–14 2026**, for example, covers the completed **Nov 30–Dec 7** evidence window, which remains visible in Supporting evidence. A quiet week or a run with no eligible evidence retains the last accepted edition.

## The observatory

[Explore the live site ↗](https://cti.brandonchaney.dev/)

![Weekly intelligence briefing, source-linked evidence, additional reports and trends](docs/images/dashboard-desktop.png)

- Weekly brief with readable paragraphs, balanced desktop columns, source-linked findings and archived editions
- Daily intelligence, searchable vulnerabilities and KEV catalog-addition trends with pointer-following details
- [IOC Explorer](https://cti.brandonchaney.dev/#explorer) with type/source filters and source-linked records
- [STIX relationships](https://cti.brandonchaney.dev/#graph) with documented MITRE ATT&CK relationships

## Validation

In the November 2026 lab acceptance pilot:

| Validation | Result |
| --- | --- |
| MISP/OpenCTI synchronization | 41 observations passed exact value/pattern and MISP provenance read-back. |
| STIX/TAXII ingestion | 220 original STIX objects retained, with incremental resume and marking-gated projection. |
| Catalog bridge replay | A three-object replay produced zero additional writes. |
| Reporting and publication | Real private staged reporting, withheld unsupported CPU drafts, source validation and HTTPS Pages deployment verified. |

The project also has automated Python, Node, infrastructure and responsive browser regression checks. These are historical acceptance results, not current collection totals or proof of production-scale operation. Feed coverage is bounded, source assertions are not independently proven ground truth, and mechanical checks cannot establish correctness of unrestricted model-generated prose.

The main lesson: successful collection, platform synchronization and model output do not by themselves make intelligence publishable. Source provenance, independent validation and a narrow publication boundary are still needed.

## Methodology

<details>
<summary>Sources, STIX/TAXII, evidence validation and public data contract</summary>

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

An editorial evidence package is built from independently sanitized public inputs. Exact report URLs, CVE identities and verified Microsoft release identities support grouping; unrelated stories and differing publisher counts remain distinct. Source health, event versus reporting date, measured substantive content changes and cutoff time constrain the selection. Title-only notices cannot become new finished briefs, and a timestamp-only change does not reopen previously covered material.

Previously covered source URLs need a measured substantive change to reenter a weekly brief. A rewritten RSS timestamp alone cannot make the same excerpt a new development.

Automatic factual composition first reuses reviewed plans or supported bounded synthesis. A verified source-grounded digest can supply a weekly edition if novel prose remains unapproved. Historical edition formats are kept readable and their original validators remain frozen for archive compatibility.

### Model grounding and independent review

The optional writer receives sanitized evidence, not the raw lab state, and drafts private prose. This deployment selects the OpenAI API with a **10,000-token project reservation limit per UTC day**; the repository default remains local Ollama. Requests reserve counted input tokens plus the maximum output allowance before generation. This guard does not track the organization’s other API usage or guarantee free usage. A draft is distinct from a publishable plan. Validation checks evidence IDs, source relevance, numbers, qualifiers, chronology, grouping and field shapes; matching words and a valid citation are not a general semantic proof.

Novel unrestricted prose remains private until independently source-reviewed. The registry [editorial_approvals.json](src/ti_brief/editorial_approvals.json) binds exact evidence and plan digests, claim hashes, review rationales and supporting source spans. The writer cannot create its own approval receipt. Every actual claim needs support, including negation, uncertainty, dates, attribution and editorial conclusions. One hosted attempt per weekly window is recorded before the request; an existing receipt or pending review leads to a verified source digest instead of another paid call. A failed generation keeps any existing token reservation. `--retry-draft` is an explicit override that can incur another charge. Draft/cache files stay in ignored `data/editorial/`; a source-grounded fallback is distinct from model-generated success.

### Publication boundary

The [public exporter](scripts/export_publication.py) collects from fixed approved original sources independently of the private platform APIs or raw reports. CIRCL projection requires permissive public markings and excludes private distribution, conflicting restrictions and sharing groups. Indicators must pass public-host/address, field and marking checks; credentials, private infrastructure, unapproved links, comments and raw source payloads are excluded. Text heuristics supplement the source allowlist and explicit projection, not a universal data-loss prevention guarantee.

The executable [snapshot validator](src/ti_brief/publication.py) is the authoritative public schema (version 7 at the time of consolidation; versions 1–6 remain readable). It rejects unknown fields, invalid timestamps, source inconsistencies, ineligible STIX objects and unsupported evidence. Synthetic fixtures are accepted only by the explicitly labeled demo. Source health, collection/export timestamps, observations, news, reviewed editions, retained historical reports and permitted STIX relationships are validated independently.

The [publisher](src/ti_brief/publish.py) only writes one validated `snapshot.json` to the isolated `intel-data` branch. It does not upload the working tree, private databases, credentials or model drafts. GitHub Pages checks out the public branch, validates it again, and copies only allowed website assets to the build. The static dashboard needs no private service or model at read time. An upload and a deployment are separate events.

The public site keeps the weekly brief, daily reporting, searchable defanged indicators, vulnerability trends and documented STIX relationships on one page. Methodology and source/license information open in short footer dialogs; old tool-page URLs redirect to the corresponding home view. Relationship edges retain source and target semantics; catalog context does not establish collected-observation attribution. The archive preserves accepted weekly editions and their evidence. The KEV trend measures catalog additions, not attacks.

</details>

## Security boundaries

This is a private defensive lab, not an internet-exposed intelligence service. The private interfaces bind to VM loopback and use SSH forwarding; database, cache, broker and S3 ports are not exposed in Compose.

- **Untrusted input:** feeds, platform results and model responses are untrusted. Indicators remain defanged, Markdown/HTML is escaped and malicious indicator URLs are never fetched. No active probing, blocking or notifications are performed.
- **Transport:** request and response sizes/times are bounded, TLS is verified, redirects and embedded URL credentials are rejected, and retries are limited to reads. Credentials are sent only to explicitly configured platform URLs; HTTP is limited to loopback or the isolated Compose bridge.
- **Secrets and local state:** private `.env` (mode 0600; restrict ACLs on Windows), databases, reports, logs and assessments stay outside Git. Container administrators can inspect environment secrets. Bootstrap credentials should be replaced with dedicated least-privilege API accounts through a deliberate migration.
- **Inference:** models get no API keys, host environment, file access or execution tools. The OpenAI writer receives only sanitized public evidence, with response storage disabled and request size and daily tokens capped. Unsupported private inference produces a marked degraded report; rejected novel editorial prose never self-approves. Locks prevent overlapping jobs and private report writes are atomic; the service uses umask 0077.
- **Publication isolation:** only independently verified, allowlisted original-source projections reach the public branch. Never relax marking or evidence checks to repair a missing public report; add source-specific adapters and tests. Public source assertions still require analyst review.

Raw STIX bundles, TAXII payloads, version history, cursors and private-feed metadata remain local. The source and marking restrictions are detailed in the methodology above. Do not run intelligence lookup/enrichment against third-party targets without authorization.

Report vulnerabilities privately to the repository owner through GitHub's available private reporting features. Never include credentials, private reports or infrastructure addresses in public issues.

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
