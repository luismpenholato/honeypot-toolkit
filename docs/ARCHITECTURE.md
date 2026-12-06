# Architecture

Honeypot Toolkit is a low-interaction Flask service packaged as a non-root Docker container.

```text
HTTP client
    |
    v
Gunicorn / Flask decoys
    |-- WordPress, cPanel, phpMyAdmin and generic admin surfaces
    |-- request metadata, redaction and attack classification
    |-- JSON logging and optional SQLite persistence
    v
Dashboard API and HTML dashboard
    |-- summary, paginated events, actor correlation, timeline and exports
```

## Trust boundaries

- Request data is untrusted and is never executed.
- `X-Forwarded-For` is used only when `TRUST_PROXY=true` and the service is behind a proxy controlled by the operator.
- The dashboard and export endpoints require `DASHBOARD_TOKEN` and should remain on a private management network.
- GeoIP and ASN enrichment use local databases. Reverse DNS is opt-in and may contact DNS infrastructure.
- SQLite is a local telemetry store, not a SIEM or a tamper-proof evidence repository.

## Actor correlation

An observed source is grouped by `observed_ip` and `header_fingerprint`. This is a defensive correlation key, not proof of a person or device identity. IP geolocation is approximate, and NAT, VPNs, cloud scanners and proxies can make the observed address different from the origin.
