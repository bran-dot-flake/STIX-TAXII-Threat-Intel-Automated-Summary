# Incremental deployment and operations

All commands run from the repository root in `/home/vboxuser/Threat-Intelligence-Platform`. Read [resources](resources.md) first. Existing prompt-injection checkouts and Ollama data must remain untouched. Do not run the complete stack merely because Compose parses.

## Approval boundary

The user's instruction explicitly requires approval before administrative changes. The owner approved installation of Ubuntu's `docker.io`, `docker-compose-v2`, `containerd` and `runc`, then Docker startup, and separately approved `vboxuser` joining the Docker group. These steps are complete. The daily system timer was subsequently approved and installed; a fresh installation remains a separate administrative action. For a fresh deployment, review `apt-get --simulate install --no-install-recommends docker.io docker-compose-v2` first; do not accept removals or unrelated upgrades. No third-party apt repository or shell-piped installer is needed.

After explicit approval, an operator can use:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends docker.io docker-compose-v2
sudo systemctl enable --now docker
```

Docker-group membership grants root-equivalent daemon access; obtain explicit approval before adding it on another machine. In this deployment, new SSH sessions have the approved access. The existing user service manager retained its old group list, so scheduling uses a system unit with `User=vboxuser` and `SupplementaryGroups=docker`; no desktop-session restart or user lingering is needed. Do not alter firewall rules, VirtualBox networking, kernel settings, swap or Ollama bindings as part of package installation.

## Configuration and inspection

```sh
python3 scripts/assess.py > assessments/ubuntu.json
python3 scripts/init_env.py
python3 scripts/validate.py
docker compose --env-file .env -f deploy/compose.json --profile misp --profile opencti --profile integration config --quiet
```

Create `assessments/` before redirecting output. `init_env.py` refuses to overwrite `.env`, generates fresh secrets without printing them, and aligns initial API keys with the bootstrapped administrators. Set `OLLAMA_MODEL=llama3.2:latest` only after verifying `ollama list` still identifies the expected installed model. Set `MISP_IMPORT_FROM_DATE` intentionally to limit historical import. No model or Python package installation is required for `PYTHONPATH=src` execution. Do not use unrestricted `docker compose config` in shared logs, because it expands secrets.

The image lock contains registry-verified Linux amd64 manifests for MISP v2.5.51, MISP modules v3.1.4, OpenCTI/worker/connector 7.261109.0, and pinned dependency images. OpenCTI's current upstream uses the Silo MinIO-compatible S3 service; the old MinIO Docker Hub artifact failed anonymous resolution. All final service references use digests. Image availability is distinct from application compatibility.

## First pilot: MISP only

```sh
python3 scripts/preflight.py misp
docker compose --env-file .env -f deploy/compose.json --profile misp pull
docker compose --env-file .env -f deploy/compose.json --profile misp up -d --no-build --wait --wait-timeout 900
```

From Windows, open a separate terminal with:

```sh
ssh -N -L 8081:127.0.0.1:8081 -L 8080:127.0.0.1:8080 spare
```

Visit MISP at `http://localhost:8081`; credentials remain in the private VM `.env`. Verify API access, a private synthetic event and then a bounded live batch:

```sh
PYTHONPATH=src python3 scripts/verify_platforms.py --misp --write-synthetic
PYTHONPATH=src python3 -m ti_brief.cli --sync-misp-only --max-records 2 --max-sync 8
```

These checks passed on the target VM. Container TCP health alone is insufficient. Confirm named-volume persistence across a stop/start. Review `docker inspect` for `OOMKilled` and restart counts without dumping container environment variables; `PYTHONPATH=src python3 scripts/container_diagnostics.py CONTAINER` redacts configured secrets from owned-container diagnostics. Measure resources using the read-only monitor. Stop MISP if needed with the same Compose file/profile and `stop`; never use `down -v`.

## Second pilot: OpenCTI only

Stop the owned MISP services before the first OpenCTI-only sizing test:

```sh
python3 scripts/preflight.py opencti
docker compose --env-file .env -f deploy/compose.json --profile opencti pull
docker compose --env-file .env -f deploy/compose.json --profile opencti up -d --no-build --wait --wait-timeout 900
```

Verify the UI at `http://localhost:8080`, authenticated GraphQL `{ me { id } }`, search health and persistent storage. `PYTHONPATH=src python3 scripts/verify_platforms.py --opencti` passed against the live platform, including its context query. Context lookup uses exact name/type filters, not broad search candidates. One worker is deployed. No optional XTM manager, Docker socket mount, ATT&CK bulk seed, enrichment connectors or mail relay is started.

## Combined integration pilot

Stop the owned pilot containers, check Windows physical memory, and run:

```sh
python3 scripts/preflight.py misp opencti integration
docker compose --env-file .env -f deploy/compose.json --profile misp --profile opencti --profile integration pull
docker compose --env-file .env -f deploy/compose.json --profile misp --profile opencti --profile integration up -d --no-build --wait --wait-timeout 900
PYTHONPATH=src python3 -m ti_brief.cli --prepare-only --max-records 2 --sync-timeout 900
```

The default feeds are CISA KEV and a small CIRCL OSINT sample. Events have deterministic UUIDs, organization-only distribution, `published=false` and `to_ids=false`; no blocking or external event sharing occurs. The MISP connector imports unpublished private events, without attachments or guessed threats. Its search batch is 100, above the pipeline's default 50-event write bound. Strict preparation can requeue a missed IOC through its existing MISP UUID. The deployed connector omits standalone vulnerability attributes, so the pipeline's CVE-only API bridge upserts those entities with MISP and original-source references after MISP read-back. Each entity type has a single writer; there is no circular synchronization.

By default, preparation writes at most 50 pending MISP records, reads back expected attributes, upserts pending CVEs, and in strict mode requires an exact CVE/indicator match with an external reference containing the MISP event UUID. This passed for all 41 initial observations across CVEs, IPs, domains, URLs and hashes. A search candidate or a running connector is insufficient. The native MD5 pattern can omit quotes around its algorithm name; this verified form is covered by a regression test. Repeated writes preserve UUIDs and native upsert identities. The initial adapters do not invent actor/campaign relationships or ATT&CK techniques.

After a successful snapshot, stop the owned platform containers before inference, then:

```sh
PYTHONPATH=src python3 -m ti_brief.cli --render-prepared --max-records 2
```

Rendering uses the saved evidence IDs and versions; changed or expired snapshots require a new preparation. Inspect the Markdown and JSON provenance, verify each cited source and timestamp, confirm no unsupported claims, and ensure Ollama `/api/ps` no longer lists the model after completion. A marked fallback is a degraded run, not acceptance. `scripts/smoke_ollama.py` independently tests real CISA + Ollama without claiming platform integration; it writes only `data/smoke` and `reports/smoke`.

## Daily scheduling, after acceptance and administrative approval

First run the complete staged job manually:

```sh
PYTHONPATH=src python3 scripts/daily_staged.py --manage-project
systemd-analyze verify deploy/ti-brief.service deploy/ti-brief.timer
```

After explicit approval, install the reviewed **system** units. The service executes as `vboxuser`, with the approved Docker group. Its fixed working directory matches this inspected deployment; change `User`, `Group`, and `WorkingDirectory` intentionally for another machine.

```sh
sudo install -m 0644 deploy/ti-brief.service deploy/ti-brief.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ti-brief.timer
sudo systemctl start --no-block ti-brief.service
systemctl list-timers ti-brief.timer
journalctl -u ti-brief.service --since today
```

The unit invokes the opt-in staged orchestrator. Containers must have the managed ownership label. The timer runs daily at 08:00 UTC, adds up to five minutes of jitter and catches up missed executions independently of interactive logins. Failures retry after 15 minutes, bounded to three starts in six hours. `TI_RESIDENT_PROFILE=misp` restores only MISP after successful inference; `all` restores both UIs when the combined resource gate passes. The recovered target uses `all` following its measured combined pilot. The timer is not enabled by checkout or CI.

The private `ti_brief.cli` stage returns 0 for a completed report, 1 for a feed/platform/operational failure, and 2 for degraded exact-excerpt reporting. Editorial fallback and publication are separate stages described in [publication operations](publication.md). Private SQLite `runs` records hold status, counts, elapsed time, guest memory/swap/load observations and a redacted model error type on failure. Monitor JSONL records guest/container resource samples. Review failures in the journal. A hard interruption can leave a historical `running` row; the OS lock releases automatically and the next run can reconcile unfinished work. Preserve failed runs for diagnosis. `--no-llm` is an explicit deterministic fallback, not an LLM success.

## Backup and recovery

Back up `.env`, private state/reports, and stopped MISP/OpenCTI named volumes to private storage before upgrades. Logical database backup and a tested restore are required before treating the lab as durable. Never commit secrets or private backups. Restore the matching secret material with encrypted data; do not generate a replacement `.env` over an existing deployment. To pause only daily automation, disable `ti-brief.timer`; to free memory, stop the owned Compose services. No cleanup script deletes volumes or unrelated images.

Upgrade intentionally: review upstream release notes, refresh `scripts/lock_images.py` selectors, resolve images, regenerate Compose, run CI, and pilot against backed-up lab data. Never replace a healthy image merely because a mutable upstream tag moved.


## Detailed data paths

The compact README diagram emphasizes public publication. This expanded Mermaid view retains the private verification and optional structured-data paths. Private platform databases are never publication inputs.

```mermaid
flowchart TB
  Feeds[CISA + CIRCL] --> Python[Python normalization]
  subgraph Lab[Private Ubuntu lab]
    Python --> State[SQLite checkpoints]
    State --> MISP[MISP]
    MISP --> Connector[Official MISP connector + CVE bridge]
    Connector --> OpenCTI[OpenCTI]
    MISP --> Verify[Exact evidence read-back]
    OpenCTI --> Verify
    Verify --> Editor[Local Ollama excerpt selection]
    Editor --> Batch[Private excerpt report]
    TAXII[TAXII 2.1 / local STIX bundle] --> STIX[Versioned STIX store]
    STIX -. optional .-> Bridge[Catalog API bridge]
    Bridge --> OpenCTI
    Timer[Daily systemd timer] --> Python
    Timer -. enabled .-> TAXII
  end
  Feeds --> Public[Independent original-source recollection]
  RSS[SANS ISC / Talos / Google GTI RSS] --> Public
  Batch -. exact versions / digest .-> Public
  STIX --> Gate[Original MITRE / marking / license gate]
  Gate --> Public
  Public --> Package[Sanitized editorial evidence]
  Package --> Facts[Deterministic factual weekly digest]
  Package -. optional private prose .-> Ollama[Local narrative composition]
  Ollama --> Claims[Independent source-bound review]
  Facts --> JSON[Public JSON / intel-data branch]
  Claims --> JSON
  JSON --> Actions[GitHub Actions validation]
  Actions --> Pages[Static GitHub Pages publication]
```

TAXII collection, the catalog bridge and publication are opt-in stages. Their absence does not turn private state into public data. When public publication is enabled, the staged job retains private exact-excerpt inference. Daily public data publishes first; automatic factual weekly composition follows, with a second public commit only for a changed weekly edition. `TI_WEEKLY_COMPOSITION=factual` is the default; `reviewed` restores optional gated model prose. Source/export contracts are in [publication](publication.md); grouping and model failure behavior are in [briefing](briefing.md).

## Editorial schedule

The daily system timer is unchanged. Application settings `TI_WEEKLY_DAY=0` (Monday), `TI_WEEKLY_HOUR_UTC=8` select completed seven-day UTC windows; daily collection creates no interim articles. Quiet runs still publish refreshed data and skip editorial inference. No additional timer or privileged service is required. The first run can backfill the most recent completed weekly window; the actual publication date remains visible. A changed weekly schedule will wait for a non-overlapping full window. [Publication model](briefing.md#weekly-publication) · [Feed and rights policy](publication.md#official-research-feeds-and-reuse-policy).

## Offline demonstration and operational entry points

This optional static demonstration requires Python 3.11+ and no platforms, model or credentials. From the repository root:

```sh
python3 scripts/build_dashboard.py --demo
python3 -m http.server 4173 --bind 127.0.0.1 --directory dist
```

Open `http://127.0.0.1:4173`. The data is visibly synthetic and cannot be published as live intelligence. In PowerShell, use `python` if `python3` is unavailable. To exercise the isolated synthetic private reporting path as well:

```sh
PYTHONPATH=src python3 -m ti_brief.cli --demo
```

Use an already installed model listed by `ollama list`; set its name in the private `OLLAMA_MODEL` configuration. Do not download another model merely to run this project. Native loopback inference, staged resource measurements and the accepted CPU model are recorded in [resources](resources.md) and [validation](validation.md). `scripts/smoke_ollama.py` tests source/model behavior separately from platform acceptance.

The accepted deployment uses `TI_RESIDENT_PROFILE=all` after a measured combined pilot; `misp` remains the conservative default. `TI_TAXII_ENABLED=true` enables bounded structured collection, `TI_STIX_OPENCTI_ENABLED=true` the optional catalog bridge, and `TI_PUBLICATION_ENABLED=true` outbound publication. `TI_NARRATIVE_ENABLED=false` retains deterministic editorial fallback. Keep the private environment and credentials out of Git. Full source options are in [.env.example](../.env.example), [STIX/TAXII](stix-taxii.md), and [publication](publication.md).

The full lab also requires Docker Compose and an installed Ollama model; optional STIX/TAXII dependencies use the pinned Python environment. Inspect resources before installation. See [resource measurements](resources.md) and [security boundaries](../SECURITY.md) for operational details.

## Public subdomain

The GitHub Pages site uses `cti.brandonchaney.dev`. DNS is a Porkbun CNAME from `cti` to `bran-dot-flake.github.io`, with no repository path. Existing apex-domain records remain in place. The project Pages custom-domain setting is configured through the GitHub API; this Actions deployment does not rely on a committed CNAME file. Assets use relative paths and work at the subdomain root. HTTPS enforcement is enabled after the GitHub-managed certificate is approved. DNS caches can temporarily retain earlier NXDOMAIN responses. Verify the DNS record, the certificate and an ordinary HTTPS request before treating migration as complete. Keep historical validation links intact; README live links use the new root URL.
