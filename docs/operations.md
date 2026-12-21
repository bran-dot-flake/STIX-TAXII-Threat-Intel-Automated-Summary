# Operations

Run commands from the repository root. The existing deployment uses `/home/vboxuser/Threat-Intelligence-Platform` on Ubuntu. The live collector, private `.env`, named volumes, installed Ollama model and systemd units are outside Git. Do not reinitialize a working deployment to apply a documentation or website change.

## Requirements and safe setup

- Python 3.11+; Docker Engine and Compose v2 for the full lab; a previously installed Ollama model bound to loopback.
- Node 24 and Chrome/Playwright are development/test tools only. They are not required on the collector or public site.
- The optional STIX/TAXII stages use the pinned dependencies in [requirements-stix.lock](../requirements-stix.lock).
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

The initializer refuses to overwrite `.env` and does not print secrets. Use [.env.example](../.env.example) as the configuration reference; choose an existing model from `ollama list` and set `OLLAMA_MODEL`. Set `MISP_IMPORT_FROM_DATE` deliberately. The infrastructure is digest-pinned using [deploy/images.lock.json](../deploy/images.lock.json); Compose parsing does not establish runtime compatibility. Never print expanded Compose configuration or credentials in shared logs.

## Platform acceptance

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

## Daily scheduling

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

## Optional STIX/TAXII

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

A failed sync or bridge leaves checkpoints and last accepted context intact. No new timer is necessary. See [methodology](methodology.md#stix-and-taxii) for eligibility and storage rules.

## Publication

Enable `TI_PUBLICATION_ENABLED=true` and set `TI_PUBLICATION_REPOSITORY` in the private environment. The same ordinary user running the timer needs existing unattended GitHub CLI authentication with the necessary repository contents-write and Actions dispatch permissions. Do not store tokens in code or shell arguments. The public repository must have Actions-based GitHub Pages enabled.

The daily orchestrator invokes these stages automatically:

```sh
PYTHONPATH=src python3 scripts/export_publication.py --publish --data-only
PYTHONPATH=src python3 scripts/compose_brief.py --editorial --cache-dir data/editorial
PYTHONPATH=src python3 scripts/export_publication.py --publish-prepared --only-new-weekly
```

These commands publish real data when authenticated; use only intentionally. `--publish --data-only` independently recollects and publishes sanitized evidence while retaining accepted editions. The editorial stage consumes the prepared snapshot; `--publish-prepared --only-new-weekly` publishes only when a weekly edition changes, and rejects a stale snapshot older than 24 hours. Running the exporter without `--publish` prepares local data without a GitHub write.

Default weekly window: Monday 08:00 UTC through the following Monday 08:00 UTC (half-open). Configure `TI_WEEKLY_DAY` and `TI_WEEKLY_HOUR_UTC` if necessary; do not add another timer. `TI_WEEKLY_COMPOSITION=factual` is the default, while `reviewed` restores optional private prose drafting with independent review. `TI_NARRATIVE_ENABLED=false` skips the optional narrative stage. Local Ollama is the default writer; the explicitly selected hosted writer is optional and subject to private credentials and a local token budget. No hosted API call is enabled by the repository defaults.

The publisher writes only `snapshot.json` to `intel-data` and dispatches [pages.yml](../.github/workflows/pages.yml) on `main`. A failed Pages dispatch is distinct from a successful data commit. Check the [Actions runs](https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary/actions) for deployment failures. Never expose private databases or bypass validation to repair an update. The site custom domain is `cti.brandonchaney.dev`, with a CNAME to `bran-dot-flake.github.io` and GitHub Pages HTTPS configuration; the Actions build does not require a committed CNAME file.

## Backup, recovery and upgrades

Back up the existing `.env`, private SQLite state/reports and consistent MISP/OpenCTI volumes to private storage. Protect matching secret material with encrypted data. A tested logical backup/restore is required for durable operation; a new `.env` is not a substitute for the existing secrets. Pause scheduling by disabling only the owned timer when authorized; stop only the project's containers to release resources. Never delete volumes or unrelated images as cleanup.

Upgrade deliberately: review upstream release notes, refresh image selectors with `scripts/lock_images.py`, resolve images, regenerate Compose, run CI and pilot against backed-up data. Do not change a healthy image simply because its tag moved.

## Offline demonstration and validation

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

In PowerShell use the Windows virtual environment Python path and set `$env:PYTHONPATH='src'`. The [CI workflow](../.github/workflows/ci.yml) also checks supported Python versions, Compose, dashboard calculations and browser interactions; follow it for the development browser setup. Historical live acceptance verified 41 observations through platform read-back, 220 bounded original STIX objects, idempotent catalog bridge replay, staged CPU inference and Pages publication. This was a small deployment, not a production capacity test or demonstrated backup restore.

For dated command outputs, resource measurements, failure investigations and deployment decisions, consult the [original development and validation archive](https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary/tree/8ffb4b9485cf298468b2eb252f8092709f90b2cc/docs). Security requirements are in [SECURITY.md](../SECURITY.md).
