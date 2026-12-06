# Contributing

Thank you for helping improve Honeypot Toolkit. Contributions should remain defensive, reproducible and safe to run in an isolated lab.

## Before opening a pull request

1. Create a branch from `main` using a focused name such as `feat/dashboard-filter` or `fix/event-retention`.
2. Do not commit `.env` files, SQLite databases, GeoIP databases, logs, credentials or real visitor data.
3. Keep decoys low-interaction: never execute request input or connect to production systems.
4. Add or update tests for behavior changes.
5. Run the validation commands locally:

```powershell
docker compose config --quiet
docker compose build
docker run --rm honeypot-toolkit/web-honeypot:local pytest -q -p no:cacheprovider
ruff check app tests
ruff format --check app tests
```

## Pull requests

Explain the problem, the defensive value, the security implications and how the change was tested. Keep one logical change per pull request. The `main` branch requires a pull request and the `test` and `container` GitHub Actions checks to pass.

## Safe test data

Use synthetic values such as `synthetic-test-only`, `lab-token-123` and private lab addresses. Do not paste real passwords, tokens, public target addresses or personal data into tests, screenshots or issues.
