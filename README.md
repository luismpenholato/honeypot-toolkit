# Honeypot Toolkit

[![CI](https://img.shields.io/github/actions/workflow/status/luismpenholato/honeypot-toolkit/ci.yml?branch=main&label=CI)](https://github.com/luismpenholato/honeypot-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/get-started/)
[![Latest release](https://img.shields.io/github/v/release/luismpenholato/honeypot-toolkit?display_name=tag&sort=semver)](https://github.com/luismpenholato/honeypot-toolkit/releases)

Reusable, Docker-first web honeypot for defensive security research, attack telemetry and isolated training environments.

> This project is a low-interaction deception service. It simulates common web surfaces, records security telemetry and deliberately does not execute attacker input.

## What it provides

- WordPress-like `/wp-login.php`, `/wp-admin/` and `/xmlrpc.php` surfaces.
- `robots.txt` decoy paths for reconnaissance experiments.
- JSON logs with request ID, client IP, forwarded IP, method, path, query, User-Agent, body size/hash and detection signals.
- Attack classification (`scanner`, path traversal, SQL injection, XSS and command-injection patterns) with a bounded risk score.
- Header fingerprint, language/browser hints, cookie/auth presence and a trusted-proxy-aware observed IP.
- Optional SQLite event store, protected dashboard and JSON event API.
- Optional local MaxMind GeoIP enrichment; no IP is sent to an external geolocation service.
- Optional ASN/organization enrichment with a local MaxMind ASN database and opt-in reverse DNS.
- Additional decoy surfaces for cPanel, phpMyAdmin and generic admin portals.
- Username correlation using a short salted hash; passwords and raw request bodies are never stored.
- Safe Docker defaults: non-root user, read-only filesystem, dropped Linux capabilities, resource limits and no-new-privileges.
- Health check and local tests.
- Configurable public service name so deployments do not expose the toolkit project name.
- Dashboard event details, source timelines, advanced filters, JSON/CSV export and configurable event retention.

## Run locally

Requirements: Docker Desktop or Rancher Desktop with Docker enabled.

```bash
docker compose up -d --build
docker logs -f honeypot-toolkit-web
```

Open `http://localhost:8080/wp-login.php` or test from PowerShell:

```powershell
curl.exe http://localhost:8080/robots.txt
curl.exe -A "sqlmap/1.8" http://localhost:8080/wp-admin/
curl.exe -X POST http://localhost:8080/wp-login.php -d "log=admin&pwd=synthetic-test-only"
```

For a deployment behind a proxy that you control, enable `TRUST_PROXY=true` so the
first address in `X-Forwarded-For` becomes `observed_ip`. Do not enable this on a
directly exposed container: clients can forge that header.

Set `PUBLIC_SERVICE_NAME` to the generic name used by the isolated decoy, for example
`customer-portal` or `partner-login`. The default health response intentionally does
not expose the toolkit version or decoy profile; set `EXPOSE_VERSION=true` only for
local diagnostics.

The dashboard supports event details, a correlated source timeline, method/risk filters,
and JSON/CSV export. Exported data keeps the same redaction rules as the event store.

Stop it with:

```bash
docker compose down
```

### Local dashboard

Copy `.env.example` to `.env`, set a long `DASHBOARD_TOKEN`, and start the service again. Then open:

```text
http://localhost:8080/dashboard?token=YOUR_TOKEN
http://localhost:8080/events?token=YOUR_TOKEN
http://localhost:8080/summary?token=YOUR_TOKEN
```

Events are stored in `data/events.sqlite3`, which is ignored by Git. Keep the dashboard disabled or behind a private network when the honeypot is public.

The dashboard includes a search box, attack-type filter, paginated event table with scroll, and an **Observed actors** table. An actor is only a correlation of an observed IP and a header fingerprint; it does not identify a person. The table can show an approximate city/country only when a local MaxMind database is installed and the source IP is public. Private addresses such as `127.0.0.1`, Docker bridge addresses and VirtualBox NAT addresses cannot be geolocated.

To start a clean local lab, stop the container first and remove only the local event database:

```powershell
docker compose down
Remove-Item .\data\events.sqlite3 -ErrorAction SilentlyContinue
```

The database persists between runs by design, so old synthetic scans can otherwise remain visible in the dashboard.

Set `WEBHOOK_URL` to an authorized internal webhook to receive redacted alerts for events at or above `ALERT_MIN_RISK`. Webhook delivery is disabled by default.

### GeoIP

Place a MaxMind GeoLite2 City database at `geoip/GeoLite2-City.mmdb` and set `GEOIP_DB=/geoip/GeoLite2-City.mmdb`. Private lab addresses such as `10.0.2.15` and `192.168.x.x` intentionally return no location. GeoIP is approximate and should not be treated as proof of identity.

For ASN and organization data, place a compatible ASN database at `geoip/GeoLite2-ASN.mmdb` and set `GEOIP_ASN_DB=/geoip/GeoLite2-ASN.mmdb`. Reverse DNS is disabled by default; enable `ENABLE_REVERSE_DNS=true` only when DNS lookups are acceptable in the deployment. Both enrichments are best-effort and do not identify a person.

Set `EVENT_RETENTION_DAYS` to the desired number of days for automatic cleanup. The default is `30`; set it to `0` to disable cleanup. Retention is enforced during event writes and is not a substitute for a formal retention policy.

## Run tests

```bash
python -m venv .venv
python -m pip install -r requirements.txt
python -m pytest
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Docker/Rancher operations](docs/OPERATIONS.md)
- [Local testing guide](docs/TESTING.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)

## Event privacy

Logs are telemetry, not a data-exfiltration mechanism. The default implementation intentionally omits raw passwords and request bodies, redacts sensitive query values, and stores only a salted short hash for usernames and header correlation. Deployers are responsible for lawful collection, retention, access control and privacy notices appropriate to their jurisdiction.

Do not connect this service to production databases, internal APIs, cloud metadata endpoints or real credentials. Deploy it on an isolated host or network and treat every request as untrusted.

## Roadmap

- Pluggable decoy profiles for WordPress, cPanel and generic admin portals.
- Configurable detection rules and JSONL file export.
- Alert webhooks with explicit opt-in and redacted payloads.
- OpenTelemetry/SIEM adapters.
- Helm chart and hardened reverse-proxy example.
