# Sprint II Runbook

The Sprint I baseline is commit `b2a6d640c80cfc1b49f9a26d047127502192d430`. Use the `sprint1-final` tag and the `sprint2` branch. The nine Flask blueprints, Postman Sprint I collections, and Sprint I report are already in the repository.

## Service ownership and host ports

| Owner | Services and ports | Professional enhancements |
|---|---|---|
| Mohammad Kourani | users 5101, logs 5102, notifications 5103 | SQLite login throttling, audit readiness, versioned inbox |
| Anthony Feghali | assets 5104, threats 5105, vulnerabilities 5106 | Compound asset search index, threat feed enrichment, file-mounted key rotation |
| Titia Saikali | incidents 5107, reports 5108, playbooks 5109 | Private saved investigations, daily incident analytics, deduplicated overdue-action alerts |

Container ports 8001 through 8009 match this order. Each service container exposes its own API and the Users blueprint for login. The monolithic entry point still serves every blueprint. All containers share one local SQLite WAL volume and a Compose bridge network. The database job initializes a new volume and applies additive SQL to an existing one. SQLite fits a single-host deployment and has one writer at a time.

## Local setup and builds

Use Python 3.12, GNU Make, Git, and Docker Compose v2. Create a virtual environment, activate it, and run `python -m pip install -r requirements-dev.txt`. Copy `.env.example` to `.env` and replace both keys with independent random values. Example generator for either value: `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Run `python app/database_setup.py` to initialize or upgrade a local database. Then run `python run.py` for the monolithic API. The legacy `init_db.py` script resets existing data.

Run these commands separately in each service directory, such as `app/services/users`:

```text
make install
make clean build package
make test
```

Install loads the runtime and engineering dependencies. Build compiles each local Python file using PyBuilder. Test runs the service's pytest module against disposable SQLite data. Package builds first, then creates a service source archive in `target/`. Clean removes service build output. The project uses the activated virtual environment and disables PyBuilder's nested environments. Run coverage from the repository root with `python -m pytest tests/test_users.py --cov=app.services.users --cov-report=term-missing`, replacing `users` with the service directory and test name.

## Deployment and HTTP demonstration

From the repository root run `docker compose up --build -d --wait`, then `docker compose ps`, `docker compose logs --tail 10 users`, and `docker compose port users 8001`. GET `/readyz` probes the service's database dependencies. Use `docker compose stop users` and `docker compose start users` for the restart demonstration. The named data volume persists across a normal `docker compose down`. The SQL seed provides course-only sample accounts.

Run `python -m tools.demo_api` and import `postman/Sprint2_HTTP_Status_and_Enhancements.postman_collection.json`. Run the entire collection against `http://127.0.0.1:5090`. The collection signs in using disposable course fixtures, checks 200 plus all six error statuses for each service, and exercises the enhancements that use API routes. Freshly restart the local demo before a full rerun so seeded alert rows and rate counters start clean. The separate loopback server illustrates real SQLite errors using a disposable harness. It accepts the `X-Lab-Fault` header only on this server. The ordinary app and Docker images do not install the harness.

For 400, inspect each endpoint's invalid input. A missing token produces 401, a disallowed signed-in employee produces 403, and an unknown resource or route produces 404. The harness executes an invalid SQL query for 500 and attempts a write through a read-only connection for 503. The generic JSON responses omit exception details. A 503 includes `Retry-After: 2`.

## Profiling and optimization

Use the same environment for both versions and avoid running other workloads during timings.

```text
git worktree add --detach ../baseline sprint1-final
python tools/profile_service.py users --checkout ../baseline --out instance/profiles/before
python tools/profile_service.py users --out instance/profiles/after
```

Substitute each of the other eight service directory names. The workload uses the Flask test client and reproducible seeded SQLite data. It performs five batches of twenty requests for median wall time. The same endpoint is then profiled with cProfile and line_profiler. memory_profiler tracks process RSS on selected route lines across three separate requests. The utility writes JSON timing summaries, `.prof` and cProfile text, line times, and memory summaries. Pytest coverage measures Sprint II service source exercised by the test suite.

## Enhancement details

- Users counts login attempts by peer address in a shared SQLite fixed window. `LOGIN_RATE_LIMIT` and `LOGIN_RATE_WINDOW_SECONDS` can be changed before restart. HTTP 429 includes the wait until the next window. A reverse proxy may group requests under its IP unless a trusted-proxy policy is separately configured.
- Logs exposes `/logs/readyz` for audit-table readiness. The contract test removes the audit table from a disposable database and checks 503 while `/` stays live.
- Notifications adds `/notifications/v2/inbox/<user_id>` with `unread_only`, `limit`, `has_more`, and `api_version`. The original `/notifications/user/<user_id>` contract remains available. A future sunset would need a published compatibility window and usage measurements.
- Assets adds the `ix_assets_criticality_status` index. The test and plan compare `EXPLAIN QUERY PLAN SELECT asset_id FROM assets WHERE criticality='Critical' AND status='Active'`.
- Threats uses a committed mock fixture by default. To use an operator-managed source, set `THREAT_FEED_URL` to a trusted HTTP(S) endpoint serving `{"indicators":[{"type":"Domain","value":"training.example","severity":"High"}]}`. It limits response size, applies a socket timeout, validates matching indicators, and reports source and failure safely.
- Vulnerabilities supports file-mounted signing keys through `compose.secrets.yaml`. Create `.secrets/flask_key` and `.secrets/jwt_key` containing independently generated values and restrict file access. Use `docker compose -f compose.yaml -f compose.secrets.yaml up -d --force-recreate users vulnerabilities` for the two-service rotation demo. Replace `jwt_key`, recreate both, verify that the old token returns 401, then sign in again and verify 200. For full-stack use, distribute the same new key to every JWT verifier before reopening traffic. The local overlay mounts the same files into the two services used for the demonstration.
- Incidents lets administrators and assigned analysts save, list, and remove private investigation bookmarks at `/incidents/saved`. Assignments are checked on save and read. The composite primary key makes repeated saves idempotent.
- Reports groups incidents by UTC date and severity over a bounded rolling window. Mean resolution hours uses resolved rows in each group and is null for groups without a resolution timestamp. Administrators and auditors can use `/reports/analytics/incident-trends?days=365`.
- Playbooks lets an administrator call `POST /playbooks/workflow-alerts/scan` with an `hours` threshold. Run it from an operator job for recurring scans. The scan writes at most one notification per pending action with an active assignee. Deduplication and notification insertion share one transaction.
