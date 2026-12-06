# Operations

## Docker Desktop or Rancher Desktop

```powershell
Copy-Item .env.example .env
# Edit .env and set a private DASHBOARD_TOKEN
docker compose up -d --build
docker compose ps
docker logs -f honeypot-toolkit-web
```

Open the dashboard only from the management workstation:

```text
http://localhost:8080/dashboard?token=YOUR_TOKEN
```

Stop the lab with `docker compose down`. The SQLite file persists in `data/events.sqlite3`; remove or archive it only when the lab is stopped and the retention policy allows it.

## Rancher or Kubernetes

This repository targets plain Docker Compose. If deploying through Rancher, keep the honeypot workload isolated, expose only the decoy listener publicly, keep the dashboard on a private management route and mount `/data` as a restricted persistent volume. Do not mount host Docker sockets, cloud credentials, production files or internal service networks.

## Health and telemetry endpoints

- `GET /healthz`: minimal service health response.
- `GET /summary?token=...`: aggregate counts.
- `GET /events?token=...`: filtered, paginated events.
- `GET /events/<request_id>?token=...`: one redacted event.
- `GET /timeline?token=...&ip=...&fingerprint=...`: correlated source timeline.
- `GET /actors?token=...`: observed-source grouping.
- `GET /export/events?token=...&format=json|csv`: filtered export.
