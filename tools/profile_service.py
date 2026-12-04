"""Repeatable local HTTP-route CPU, line and memory profiling with synthetic data."""
import argparse
import cProfile
from inspect import unwrap
import json
import os
from pathlib import Path
import platform
import pstats
import sqlite3
import statistics
from tempfile import TemporaryDirectory
from time import perf_counter
import sys
from contextlib import closing

from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryProfiler, show_results

CASES = {
    "users": ("POST", "/users/login", "users.login", 401),
    "logs": ("GET", "/logs/search?severity=Critical", "logs.search_logs", 200),
    "notifications": ("GET", "/notifications/user/1", "notifications.get_user_notifications", 200),
    "assets": ("GET", "/assets/search?criticality=Critical&status=Active", "assets.search_assets", 200),
    "threats": ("GET", "/threats/search?severity=Critical", "threats.search_threats", 200),
    "vulnerabilities": ("GET", "/vulnerabilities/search?status=Closed", "vulnerabilities.search_vulnerabilities", 200),
    "incidents": ("GET", "/incidents", "incidents.get_all_incidents", 200),
    "reports": ("GET", "/reports/activity", "reports.activity_report", 200),
    "playbooks": ("GET", "/playbooks", "playbooks.get_all_playbooks", 200),
}
SEED = """
CREATE TEMP TABLE seq(n INTEGER PRIMARY KEY);
WITH RECURSIVE nums(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM nums WHERE n<6000)
    INSERT INTO seq SELECT n FROM nums;
INSERT INTO users(full_name, username, email, password_hash, department, role, account_status, created_date)
 SELECT 'Profile Account', 'profile_'||n, 'profile_'||n||'@example.test', 'disabled', 'Lab',
        'Regular Employee', 'Inactive', '2026-10-01' FROM seq;
INSERT INTO logs(user_id,action,description,timestamp,severity,related_service)
 SELECT 1,'PROFILE','Synthetic profile record',datetime('2026-10-01','+'||n||' seconds'),
        CASE WHEN n%500=0 THEN 'Critical' ELSE 'Information' END,'Profile' FROM seq;
INSERT INTO notifications(user_id,title,message,notification_type,severity,creation_date)
 SELECT CASE WHEN n%500=0 THEN 1 ELSE 2 END,'Profile message','Synthetic','System Notification','Low',
        datetime('2026-10-01','+'||n||' seconds') FROM seq;
INSERT INTO assets(asset_name,asset_type,ip_address,department,owner_id,criticality,status,created_date,updated_date)
 SELECT 'Profile Asset '||n,'Server','192.0.2.1','Lab',1,CASE WHEN n%500=0 THEN 'Critical' ELSE 'Low' END,
        'Active','2026-10-01','2026-10-01' FROM seq;
INSERT INTO threats(threat_type,threat_value,description,severity,source,date_added,updated_date)
 SELECT 'Domain','profile-'||n||'.example','Synthetic',CASE WHEN n%500=0 THEN 'Critical' ELSE 'Low' END,
        'Lab',datetime('2026-10-01','+'||n||' seconds'),'2026-10-01' FROM seq;
INSERT INTO vulnerabilities(title,description,cve_id,cvss_score,severity,asset_id,discovery_source,status,
                            created_date,updated_date)
 SELECT 'Profile vulnerability','Synthetic','CVE-2026-'||(10000+n),1,'Low',1,'Lab',
        CASE WHEN n%500=0 THEN 'Closed' ELSE 'Open' END,'2026-10-01','2026-10-01' FROM seq;
INSERT INTO incidents(title,description,category,severity,reporter_id,status,created_date,updated_date)
 SELECT 'Profile incident '||n,'Synthetic','Phishing Attack','Low',1,'Open',
        datetime('2026-10-01','+'||n||' seconds'),'2026-10-01' FROM seq WHERE n<=240;
INSERT INTO investigation_notes(incident_id, analyst_id,note_content,created_timestamp)
 SELECT incident_id,2,'Synthetic investigation note','2026-10-01' FROM incidents WHERE title LIKE 'Profile incident %';
INSERT OR IGNORE INTO playbooks(name,description,incident_category,severity,created_by,created_date)
 SELECT 'Profile playbook','Synthetic',category,severity,1,'2026-10-01'
 FROM (SELECT DISTINCT category FROM incidents) CROSS JOIN
      (SELECT 'Low' AS severity UNION SELECT 'Medium' UNION SELECT 'High' UNION SELECT 'Critical');
INSERT OR IGNORE INTO response_actions(playbook_id,action_description,step_number,status,created_date,updated_date)
 SELECT playbook_id,'Synthetic action',n,'Pending','2026-10-01','2026-10-01'
 FROM playbooks CROSS JOIN seq WHERE n<=12;
ANALYZE;
"""


def build_fixture(source, database):
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        for script in sorted((source / "database").glob("*.sql")):
            connection.executescript(script.read_text(encoding="utf-8"))
        connection.executescript(SEED)
        connection.commit()


def measure(args, database):
    sys.path.insert(0, str(args.checkout))
    os.environ.update(
        SECRET_KEY="sprint-course-fixture-key-00000000",
        JWT_SECRET="sprint-course-fixture-jwt-00000000",
        DATABASE_PATH=str(database), LOGIN_RATE_LIMIT="100000",
    )
    os.environ.pop("ACTIVE_SERVICE", None)
    from app import create_app
    from app.common.auth import create_token
    from app.extensions import db
    from app.services.users.models import User
    from sqlalchemy import event

    app = create_app()
    with app.app_context():
        auth = {"Authorization": "Bearer " + create_token(db.session.get(User, 1))}
        engine = db.engine
    route = unwrap(app.view_functions[CASES[args.service][2]])
    method, path, _, expected = CASES[args.service]
    client = app.test_client()
    body = {"username": "profile-missing", "password": "invalid"} if method == "POST" else None
    statements = 0

    @event.listens_for(engine, "before_cursor_execute")
    def count_statement(*_):
        nonlocal statements
        statements += 1

    def request_once():
        response = client.open(path, method=method, headers=auth, json=body)
        if response.status_code != expected:
            raise RuntimeError(f"{method} {path} returned {response.status_code}: {response.get_data(as_text=True)}")

    request_once()
    samples = []
    sql_before = statements
    for _ in range(5):
        start = perf_counter()
        for _ in range(args.requests):
            request_once()
        samples.append(1000 * (perf_counter() - start) / args.requests)
    sql_per_request = (statements - sql_before) / (5 * args.requests)

    args.out.mkdir(parents=True, exist_ok=True)
    prefix = args.out / args.service
    cpu = cProfile.Profile()
    cpu.enable()
    for _ in range(args.requests):
        request_once()
    cpu.disable()
    cpu.dump_stats(str(prefix.with_suffix(".prof")))
    with prefix.with_suffix(".cpu.txt").open("w", encoding="utf-8") as stream:
        pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats("cumulative").print_stats(30)

    lines = LineProfiler()
    lines.add_function(route)
    lines.enable_by_count()
    try:
        for _ in range(args.requests):
            request_once()
    finally:
        lines.disable_by_count()
    with prefix.with_suffix(".line.txt").open("w", encoding="utf-8") as stream:
        lines.print_stats(stream=stream)

    memory = MemoryProfiler()
    memory.add_function(route)
    memory.enable_by_count()
    try:
        for _ in range(3):
            request_once()
    finally:
        memory.disable_by_count()
    with prefix.with_suffix(".memory.txt").open("w", encoding="utf-8") as stream:
        show_results(memory, stream=stream, precision=3)

    result = {
        "service": args.service, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "platform": platform.platform(), "method": method, "path": path, "expected": expected,
        "requests_per_batch": args.requests, "median_ms": round(statistics.median(samples), 4),
        "sample_ms": [round(sample, 4) for sample in samples], "sql_per_request": sql_per_request,
        "cpu_total_seconds": round(sum(stats.inlinetime for stats in cpu.getstats()), 6),
    }
    prefix.with_suffix(".json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))
    engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=CASES)
    parser.add_argument("--checkout", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--out", type=Path, default=Path("instance/profiles"))
    parser.add_argument("--requests", type=int, default=20)
    args = parser.parse_args()
    args.checkout = args.checkout.resolve()
    if args.requests < 1:
        parser.error("--requests must be positive")
    with TemporaryDirectory(prefix="eece435l-profile-") as folder:
        database = Path(folder) / "profile.db"
        build_fixture(args.checkout, database)
        measure(args, database)


if __name__ == "__main__":
    main()
