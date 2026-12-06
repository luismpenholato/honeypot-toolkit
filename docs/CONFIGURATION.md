# Configuration

Copy `.env.example` to `.env` for local use. The compose file passes these values to the container.

| Variable | Default | Purpose |
| --- | --- | --- |
| `IDENTITY_SALT` | local development value | Salt for short username/session correlation hashes. Use a random secret in deployments. |
| `PUBLIC_SERVICE_NAME` | `customer-portal` | Generic name returned by `/healthz`. |
| `DASHBOARD_ENABLED` | `false` | Enables dashboard and telemetry APIs. |
| `DASHBOARD_TOKEN` | empty | Required dashboard token. Keep it private. |
| `TRUST_PROXY` | `false` | Trust the first `X-Forwarded-For` address only behind your own proxy. |
| `EVENT_DB_PATH` | `/data/events.sqlite3` | SQLite event-store path. |
| `EVENT_RETENTION_DAYS` | `30` | Automatic retention window; `0` disables cleanup. |
| `GEOIP_DB` | `/geoip/GeoLite2-City.mmdb` | Optional local city database. |
| `GEOIP_ASN_DB` | `/geoip/GeoLite2-ASN.mmdb` | Optional local ASN database. |
| `ENABLE_REVERSE_DNS` | `false` | Enables best-effort reverse DNS for public IPs. |
| `EXPOSE_VERSION` | `false` | Exposes version/profile for diagnostics. Keep disabled publicly. |
| `COOKIE_SECURE` | `false` | Set `true` when HTTPS is terminated correctly. |
| `WEBHOOK_URL` | empty | Optional authorized alert destination. |
| `ALERT_MIN_RISK` | `70` | Minimum risk for webhook alerts. |

Passwords, tokens and raw request bodies are not stored. Query values with sensitive key names are redacted; body size and SHA-256 are retained for correlation.
