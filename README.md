<p align="center"><img src="website/assets/parallax-mark.svg" width="56" alt="PARALLAX orbital mark"></p>
<h1 align="center">PARALLAX</h1>
<p align="center"><strong>Intelligence Observatory</strong></p>

<hr>

<p align="center"><strong>MISP · OpenCTI · STIX/TAXII · Ollama · GitHub Pages</strong></p>



<p align="center">Public signals. Source-linked context. Weekly perspective.<br>Daily evidence, a private intelligence lab, and a separately validated public observatory.</p>

<p align="center">
  <a href="https://cti.brandonchaney.dev/">Live Observatory ↗</a> ·
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> · <a href="#implementation">Implementation</a> ·
  <a href="#results">Results</a> · <a href="#documentation">Documentation</a>
</p>

<hr>

## Overview

This project collects intelligence daily and publishes one evidence-grounded weekly executive briefing. CISA, CIRCL and MITRE ATT&CK® support the private MISP/OpenCTI lab; official SANS ISC, Cisco Talos, Google Threat Intelligence, CERT-EU and UK NCSC RSS feeds broaden the public editorial coverage. Weekly briefs require a substantive, source-reviewed summary or supported bounded synthesis. Title-only notices cannot become finished briefs. The existing CPU-only Ollama model remains available for private drafts; novel prose requires independent review. Daily refreshes keep searchable intelligence and statistics current while the latest accepted weekly briefing stays visible.

The project explores the engineering needed to make that workflow dependable: interoperable STIX/TAXII ingestion, source-aware correlation, independent read-back, bounded local inference and a deliberate public/private boundary. The static site stays available when the lab is offline; fresh intelligence resumes when collection returns.

## Architecture

<p align="center"><img src="docs/images/architecture.svg" width="100%" alt="Public sources feed private correlation and an independent public exporter; curated evidence passes through local Ollama, claim validation, and GitHub Pages. Private databases remain local."></p>

MISP/OpenCTI and versioned STIX storage serve the private lab. The public exporter independently recollects approved CISA/CIRCL evidence and bounded official research-feed metadata; only revalidated excerpts and approved MITRE projections can cross from lab state. Ollama composes from the sanitized publication input, and a separate claim gate precedes the public JSON commit. TAXII and its catalog bridge are optional. [Detailed data paths and operations](docs/deployment.md#detailed-data-paths).

## Implementation

### Collection and correlation

Python normalizes CISA KEV additions and a bounded CIRCL sample, writes source-attributed private MISP events, and verifies OpenCTI entities against exact values and MISP references. An official MISP connector handles indicators/observables; a CVE bridge covers standalone vulnerabilities. STIX/TAXII processing retains original objects, source relationships, version history and resumable checkpoints in a separate store. Relationships are never inferred from matching names. [STIX/TAXII contract](docs/stix-taxii.md).

### Analysis and reporting

Completed seven-day UTC windows drive the weekly edition. Exact report references, CVEs and identified Microsoft releases group related coverage without merging unrelated campaigns. The weekly workflow uses validated evidence and source-reviewed prose. Ollama can prepare private drafts; an optional, budget-guarded OpenAI writer supports the same private draft workflow. Generated text cannot approve itself. Unverified drafts stay private, and publication retains the last accepted briefing. Evidence and previous weekly editions remain available. [Reporting and grounding](docs/briefing.md).

### Publication

The exporter independently checks original sources and produces a validated public JSON snapshot. GitHub Actions builds the static website from that snapshot, preserving source links, evidence views and historical editions. The KEV chart counts catalog additions; underlying source-report counts remain available for technical analysis. Private platform databases stay in the lab. [Publication workflow](docs/publication.md).

## Intelligence tools

| Tool | What it exposes |
| --- | --- |
| [IOC Explorer](https://cti.brandonchaney.dev/explorer.html) | Public IPs, domains, URLs, hashes and CVEs; type/source filters, collection history and shareable source records |
| [Source health](https://cti.brandonchaney.dev/sources.html) | Last attempts and successes, freshness, retained data and a separate MITRE catalog state |
| [About / Methodology](https://cti.brandonchaney.dev/about.html) | The architecture, public/private boundary, source chronology and editorial gates |

The frontend uses one shared token-based stylesheet, sticky active navigation, a `/` search shortcut, titled weekly archive cards and PARALLAX brand assets. [Focused launch status and next steps](docs/launch.md).

## Results

[Read the threat intelligence brief ↗](https://cti.brandonchaney.dev/)

![Weekly intelligence briefing, source-linked evidence, additional reports and trends](docs/images/dashboard-desktop.png)

## Documentation

| Guide | Purpose |
| --- | --- |
| [STIX/TAXII](docs/stix-taxii.md) | Parsing, synchronization, version history and the optional catalog bridge |
| [Briefing](docs/briefing.md) | Editorial grouping, claim checks, fallbacks and reporting chronology |
| [Publication](docs/publication.md) | Public schemas, original-source export and GitHub Pages |
| [Validation](docs/validation.md) | Current checks, integration acceptance and detailed historical evidence |
