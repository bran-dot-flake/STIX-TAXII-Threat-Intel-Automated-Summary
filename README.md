<p align="center"><img src="website/assets/parallax-mark.svg" width="56" alt="PARALLAX orbital mark"></p>
<h1 align="center">PARALLAX</h1>
<p align="center"><strong>Intelligence Observatory</strong></p>
<p align="center"><strong>MISP · OpenCTI · STIX/TAXII · Ollama · GitHub Pages</strong></p>
<p align="center">
  <a href="https://cti.brandonchaney.dev/">Live Observatory ↗</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#implementation">Implementation</a> ·
  <a href="#results">Results</a>
</p>

## Overview

PARALLAX is a threat intelligence pipeline that collects public intelligence daily, integrates structured data into a private MISP/OpenCTI lab, and publishes a source-linked weekly executive briefing. It was built to explore how intelligence can be collected, correlated, validated and presented to security analysts without exposing private platform data or relying on unrestricted model-generated claims.

The public observatory stays available when the lab is offline. New intelligence refreshes when collection resumes; the last accepted weekly briefing remains visible.

## Architecture

<p align="center"><img src="docs/images/architecture.svg" width="100%" alt="Private intelligence lab and independent public-source publication pipeline with validation before GitHub Pages."></p>

The Ubuntu lab and public observatory are separate. The lab maintains its own platform databases, versioned STIX objects and private reports. A separate exporter recollects approved public sources, checks evidence and markings, and writes only a validated snapshot to the `intel-data` branch. GitHub Actions validates that snapshot again, builds the static website and deploys it to GitHub Pages.

## Implementation

### Collection and correlation

Python normalizes CISA Known Exploited Vulnerabilities (KEV) and a bounded CIRCL OSINT sample into source-attributed MISP events. An official MISP connector handles indicators and observables in OpenCTI; a CVE bridge covers standalone vulnerabilities. Exact values and source references are read back before the pipeline treats synchronization as successful.

STIX 2.1/TAXII 2.1 processing preserves original objects, versions, explicit relationships and resumable synchronization checkpoints. MITRE ATT&CK® provides catalog context; no actor or technique attribution is inferred from unrelated indicators.

### Analysis and reporting

Official SANS ISC, Cisco Talos, Google Threat Intelligence, CERT-EU and UK NCSC feeds widen public reporting beyond vulnerability advisories. Completed seven-day UTC windows drive weekly editions. Evidence is grouped using explicit CVE, report and release identities, not merely overlapping names.

Local Ollama can draft private reports and editorial prose. Reviewed plans and supported bounded synthesis produce accepted editions; a source-grounded fallback keeps the weekly pipeline moving when novel prose cannot be independently verified. Source links, publication dates and qualifications remain attached to the evidence.

### Automation and publication

The systemd timer runs daily at 08:00 UTC with a short randomized delay. It manages only the lab's owned containers, separates platform activity from resource-limited CPU inference, and invokes independent public collection even after private-stage failures when publication is enabled.

Daily data publishes independently of the weekly brief. New weekly editions publish only when changed; prior editions remain in the archive. GitHub Actions builds the site from the isolated public branch, not the private database or report directories.

## Results

[Explore the live threat intelligence observatory ↗](https://cti.brandonchaney.dev/)

![Weekly intelligence briefing, source-linked evidence, additional reports and trends](docs/images/dashboard-desktop.png)

The dashboard includes:

- Weekly executive briefing and historical editions
- Daily intelligence, KEV trends and searchable vulnerabilities
- [IOC Explorer](https://cti.brandonchaney.dev/#explorer) with type/source filters and source-linked records
- [STIX relationships](https://cti.brandonchaney.dev/#graph) with documented MITRE ATT&CK relationships

In the November 2026 lab acceptance pilot, 41 observations passed exact MISP/OpenCTI read-back, and a bounded TAXII import retained 220 original STIX objects. These are historical validation results, not current collection totals. Live operation, regression coverage and reproducible procedures are documented in the guides below.

The key engineering takeaway is that successful collection, platform synchronization, and model output do not by themselves establish publishable intelligence. Source provenance, independent validation and a deliberately narrow publication boundary remain necessary.

## Documentation

- [Methodology](docs/methodology.md) — sources, STIX/TAXII, evidence validation, editorial rules and public data boundary
- [Operations](docs/operations.md) — setup, daily scheduling, publication, recovery and tests
- [Security boundaries](SECURITY.md) — private data, credentials and reporting policy

[Historical development and acceptance records](https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary/tree/8ffb4b9485cf298468b2eb252f8092709f90b2cc/docs) remain available at the original commit.
