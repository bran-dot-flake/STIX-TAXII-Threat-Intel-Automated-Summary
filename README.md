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

This project utilizes the following eight sources:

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

I retain the source, publication dates, collection dates, and available original references so that each record can be understood in the context in which it was published.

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

### What do MISP and OpenCTI do?

[MISP](https://www.misp-project.org/) is a platform for storing, organizing, and sharing threat intelligence. In this project, I use MISP to turn incoming intelligence into structured events with attributes and source references. Imported events remain private to the lab organization.

[OpenCTI](https://www.opencti.io/) represents intelligence as a knowledge graph: entities such as vulnerabilities, indicators, threat actors, and malware can be connected through relationships. I use the MISP connector to synchronize supported indicators and observables into OpenCTI, alongside a narrower bridge for CVEs (Common Vulnerabilities and Exposures).

For example, when the CISA catalog identifies an exploited CVE, the pipeline represents that vulnerability in MISP and carries its identity and provenance into OpenCTI. I then read back the expected values or patterns and the originating MISP event identity. A successful API request alone does not establish that the intended intelligence is represented correctly.

### How do STIX and TAXII fit into the project?

[STIX (Structured Threat Information Expression)](https://oasis-open.github.io/cti-documentation/stix/intro.html) defines a common way to describe threat intelligence as objects and relationships. [TAXII (Trusted Automated Exchange of Intelligence Information)](https://oasis-open.github.io/cti-documentation/taxii/intro.html) defines a protocol for exchanging that intelligence.

I added STIX 2.1/TAXII 2.1 ingestion to retrieve original MITRE ATT&CK Enterprise objects, including techniques, groups, malware, tools, and their documented relationships. The collector stores original objects and their versions locally, preserves relationship direction and source information, and uses checkpoints to resume incremental collection.

Suppose ATT&CK documents that a particular threat group uses a technique. PARALLAX can preserve and display that documented relationship, but it cannot conclude that an IP address from a separate CIRCL record belongs to that group simply because both entries appear in the same system.

## Weekly Brief

### How does a week of intelligence become a readable report?

The daily collector provides individual reports, vulnerabilities, and indicators. These are useful for investigation, but reading them individually does not necessarily tell an analyst what changed over the course of a week. The weekly brief organizes related developments into a smaller set of findings with supporting evidence.

Each edition uses a completed seven-day evidence window (Monday at 08:00 UTC to the next Monday at 08:00 UTC). Related records are grouped using explicit links, CVE identifiers, and verified release identities.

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

I use OpenAI in the deployed public editorial workflow, and local inference in the private lab. The public writer receives a sanitized package of public evidence, not the contents of the intelligence platforms. It can propose a more cohesive narrative when reviewed text or a supported fixed synthesis is unavailable.

A model might correctly identify two related reports but incorrectly imply that a particular actor was responsible, or remove an important qualifier such as *suspected*. A citation alone does not establish that the source supports the resulting claim. For this reason, unrestricted model-generated prose is held privately for claim-by-claim review. The [editorial approval registry](src/ti_brief/editorial_approvals.json) associates approved claims with the exact evidence, supporting source passages, and review rationale. The writer cannot approve its own output.

While a draft awaits approval, the verified source digest can be published instead. Validation checks that the accepted edition refers to the evidence provided and preserves relevant identities, quantities, qualifications, and chronology. Daily intelligence refreshes independently of the weekly briefing. Previous accepted editions remain in the archive; if a completed week contains no eligible evidence, the last accepted edition is retained. An edition is labeled by its release week, while the actual evidence window remains visible in its supporting evidence.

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

A security analyst could start with the weekly brief, follow a referenced CVE into the vulnerability list, and review the original advisory to determine whether it warrants investigation.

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
