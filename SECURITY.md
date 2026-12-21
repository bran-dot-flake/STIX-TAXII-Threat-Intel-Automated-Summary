# Security boundaries

This is a private defensive lab. Bind both UIs to VM loopback and use SSH forwarding. There are no exposed database, cache, broker, S3, or Ollama ports in Compose. The pipeline runs as an ordinary user and cannot execute model tools. It never opens URLs found inside intelligence.

Treat feeds, source recommendations, platform search results and model responses as untrusted. Private excerpt selection accepts known evidence IDs and complete approved source excerpts. The separate editorial path drafts cited claims from a sanitized public fact ledger; independent checks retain names, numbers, qualifiers, chronology and supported relationships. An ID or valid JSON alone does not establish factual grounding. Unsupported narrative stays private or receives a checked source fallback. These controls do not establish source truth or make quoted source instructions safe to follow. No actor/technique relationship is inferred from matching names. Markdown/HTML is escaped and indicators remain defanged. [Grounding contract](docs/methodology.md#model-grounding-and-independent-review).

HTTP enforces response/time limits, verifies TLS, rejects redirects and embedded URL credentials, and retries only reads. Credentials are sent only to explicitly configured platform URLs. Use HTTP platform URLs only on VM loopback or the isolated Compose bridge; use HTTPS with valid certificates elsewhere. No certificate-verification bypass is provided. Malicious indicator URLs are never fetched.

`.env`, SQLite state, real reports, assessments and operational logs are ignored by Git. Generate `.env` exclusively with mode 0600; Windows users must restrict its ACL themselves. Never attach it to an issue. Container admins can inspect environment secrets; initial API credentials use lab administrators so deployment can bootstrap. Create dedicated least-privilege API users after validating integration and rotate the initial credentials through a deliberate migration. Never expose this setup as an Internet service.

The LLM receives no API keys, host environment, file access or execution tools. Failed exact-excerpt inference generates a degraded private report, exits 2 and leaves the queue pending. Editorial inference has a separate source-grounded fallback; rejected prose is never automatically published. Checked overview claims can survive a rejected supporting summary only after a source-derived replacement and full final-plan validation. Feed/platform failures exit 1 without acknowledging unfinished reports. A lock prevents overlapping jobs. Report files are written atomically, and private systemd service files use umask 0077.

Do not run intelligence lookup/enrichment against third-party targets without authorization. Nothing in this project probes IOCs, blocks traffic, or sends notifications. Optional automatic publication is limited to the public boundary below.

Report vulnerabilities privately to the repository owner through GitHub's available private reporting features. Avoid public issues containing secrets, private reports, or infrastructure addresses.
## Public dashboard boundary

The dashboard publishes a separate original-source projection, not the private
database or raw report directories. `publication.py` enforces source, marking,
address, field, and exact-evidence checks. `publish.py` writes one sanitized JSON
file to an isolated branch using existing GitHub CLI authentication. It never
uploads the working tree or exports a credential. The static build validates the
snapshot again and copies only allowlisted frontend files. See
[publication operations](docs/methodology.md#publication-boundary) for the contract and failure behavior.

Do not extend the publisher to accept private MISP events or remove marking checks
to make a missing report appear. Add a source-specific adapter and tests before
enabling another public source. Public source assertions still need analyst review.

## STIX/TAXII

Raw STIX bundles, TAXII payloads, version history, cursors, and private-feed
metadata stay in ignored local SQLite state. The public MITRE namespace is reserved
for its exact original discovery/root/Enterprise collection; bundle imports receive
a different namespace. Private-feed auth is never sent to the public MITRE origin.
TAXII requests verify TLS, reject redirects/cross-origin roots, and have persistent
request, size, and time limits. Indicator URLs are not fetched.

Public STIX data requires resolved permissive markings and the reviewed source
license. Unknown/granular/restricted markings, inactive objects, and dangling edges
are withheld. Only original IDs and source-supported relationships are projected;
no LLM attribution is added. The optional OpenCTI catalog bridge remains private
and uses read-back before checkpointing. See [STIX operations](docs/methodology.md#stix-and-taxii).
