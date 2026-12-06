# Testing guide

Run these tests only against the local lab or another system you own.

```powershell
$env:DASHBOARD_ENABLED="true"
$env:DASHBOARD_TOKEN="lab-token-123"
docker compose up -d --build

curl.exe http://localhost:8080/healthz
curl.exe -A "sqlmap/1.8" "http://localhost:8080/search?q=UNION%20SELECT%201"
curl.exe --path-as-is http://localhost:8080/../../etc/passwd
curl.exe -X POST http://localhost:8080/wp-login.php -d "log=admin&pwd=synthetic-test-only"
curl.exe -A "nmap/7.94" http://localhost:8080/phpmyadmin/
```

Watch `docker logs -f honeypot-toolkit-web`, then open the dashboard and verify:

- the event appears in Recent events;
- the risk and attack type are classified;
- the Observed actors row has the expected fingerprint and User-Agent;
- Details shows only redacted metadata;
- Source timeline correlates the synthetic requests;
- JSON and CSV exports download successfully.

Clean the local lab when appropriate:

```powershell
docker compose down
Move-Item .\data\events.sqlite3 .\data\events.sqlite3.backup -ErrorAction SilentlyContinue
```
