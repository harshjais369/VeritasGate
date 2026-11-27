import os
import sqlite3
import json
import hashlib
import time
import fnmatch
from typing import Optional, Any
import jwt

DEFAULT_DB_PATH = os.getenv("DATABASE_PATH", os.path.join("db", "veritasgate.db"))
DEFAULT_JWT_SECRET = os.getenv("JWT_SECRET", "veritasgate-super-secret-key-2026-production-zt")

class Database:
    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        db_dir = os.path.dirname(os.path.abspath(self.db_path))
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self._init_db()

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # 1. clients table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    api_key_hash TEXT,
                    allowed_scopes TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            """)

            # 2. policies table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS policies (
                    policy_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT NOT NULL,
                    route_pattern TEXT NOT NULL,
                    rate_limit_per_min INTEGER NOT NULL,
                    burst_threshold INTEGER NOT NULL,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE
                );
            """)

            # 3. request_logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS request_logs (
                    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    http_method TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            """)

            # 4. incidents table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    trigger_reason TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    llm_explanation TEXT NOT NULL,
                    recommended_policy TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE
                );
            """)

            # 5. policy_audit_log table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS policy_audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT,
                    policy_id INTEGER NOT NULL,
                    admin_user TEXT NOT NULL,
                    prev_rule TEXT NOT NULL,
                    new_rule TEXT NOT NULL,
                    applied_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (policy_id) REFERENCES policies(policy_id) ON DELETE CASCADE
                );
            """)
            conn.commit()

    def seed_demo_data(self, jwt_secret: str = DEFAULT_JWT_SECRET) -> dict[str, dict]:
        """
        Seeds 5 realistic demo clients and policies if not present.
        Returns credentials dictionary mapping client_id -> {jwt, api_key}.
        """
        demo_clients = [
            {
                "client_id": "tok_partner_01",
                "name": "Partner B2B Integration Service",
                "api_key": "vg_key_partner_01_99x",
                "allowed_scopes": ["read:orders", "write:orders", "read:users"],
                "status": "ACTIVE",
                "policies": [
                    {"route_pattern": "/v1/orders/*", "rate_limit_per_min": 60, "burst_threshold": 20},
                    {"route_pattern": "/v1/users/*", "rate_limit_per_min": 60, "burst_threshold": 20},
                ],
            },
            {
                "client_id": "tok_client_04",
                "name": "Client Tier 04 (Finance & Invoices)",
                "api_key": "vg_key_client_04_44a",
                "allowed_scopes": ["read:invoices", "read:orders"],
                "status": "ACTIVE",
                "policies": [
                    {"route_pattern": "/v1/invoices/*", "rate_limit_per_min": 60, "burst_threshold": 5},
                ],
            },
            {
                "client_id": "tok_mobile_09",
                "name": "Mobile Consumer App Client",
                "api_key": "vg_key_mobile_09_11z",
                "allowed_scopes": ["read:products", "read:orders"],
                "status": "ACTIVE",
                "policies": [
                    {"route_pattern": "/v1/products/*", "rate_limit_per_min": 60, "burst_threshold": 8},
                ],
            },
            {
                "client_id": "tok_analytics_02",
                "name": "Analytics & Metrics Ingestion Pipeline",
                "api_key": "vg_key_analytics_02_77k",
                "allowed_scopes": ["read:metrics", "read:users"],
                "status": "ACTIVE",
                "policies": [
                    {"route_pattern": "/v1/metrics/*", "rate_limit_per_min": 120, "burst_threshold": 30},
                ],
            },
            {
                "client_id": "tok_internal_svc",
                "name": "Internal Fleet Admin Worker",
                "api_key": "vg_key_internal_svc_000",
                "allowed_scopes": ["*"],
                "status": "ACTIVE",
                "policies": [
                    {"route_pattern": "/v1/*", "rate_limit_per_min": 90, "burst_threshold": 25},
                ],
            },
        ]

        credentials = {}

        with self.get_connection() as conn:
            cursor = conn.cursor()
            for c in demo_clients:
                client_id = c["client_id"]
                key_hash = hashlib.sha256(c["api_key"].encode("utf-8")).hexdigest()
                scopes_json = json.dumps(c["allowed_scopes"])

                cursor.execute("""
                    INSERT OR IGNORE INTO clients (client_id, name, api_key_hash, allowed_scopes, status)
                    VALUES (?, ?, ?, ?, ?)
                """, (client_id, c["name"], key_hash, scopes_json, c["status"]))

                # Seed policies
                for p in c["policies"]:
                    cursor.execute("""
                        SELECT policy_id FROM policies WHERE client_id = ? AND route_pattern = ?
                    """, (client_id, p["route_pattern"]))
                    row = cursor.fetchone()
                    if not row:
                        cursor.execute("""
                            INSERT INTO policies (client_id, route_pattern, rate_limit_per_min, burst_threshold)
                            VALUES (?, ?, ?, ?)
                        """, (client_id, p["route_pattern"], p["rate_limit_per_min"], p["burst_threshold"]))

                # Generate signed JWT
                payload = {
                    "sub": client_id,
                    "name": c["name"],
                    "scopes": c["allowed_scopes"],
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 31536000,  # 1 year validity
                }
                token = jwt.encode(payload, jwt_secret, algorithm="HS256")
                credentials[client_id] = {
                    "jwt": token,
                    "api_key": c["api_key"],
                    "name": c["name"],
                    "scopes": c["allowed_scopes"],
                }

            conn.commit()

        return credentials

    # --- Client Queries ---
    def get_client(self, client_id: str) -> Optional[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,))
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            res["allowed_scopes"] = json.loads(res["allowed_scopes"])
            return res

    def get_client_by_api_key_hash(self, key_hash: str) -> Optional[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM clients WHERE api_key_hash = ?", (key_hash,))
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            res["allowed_scopes"] = json.loads(res["allowed_scopes"])
            return res

    def list_clients(self) -> list[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT client_id, name, status, allowed_scopes, created_at FROM clients ORDER BY client_id ASC")
            rows = cursor.fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["allowed_scopes"] = json.loads(item["allowed_scopes"])
                results.append(item)
            return results

    def update_client_status(self, client_id: str, status: str) -> bool:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE clients SET status = ? WHERE client_id = ?", (status, client_id))
            conn.commit()
            return cursor.rowcount > 0

    # --- Policy Queries ---
    def get_effective_policy(self, client_id: str, route: str) -> dict:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM policies WHERE client_id = ?", (client_id,))
            rows = cursor.fetchall()

            matched_policy = None
            for row in rows:
                pattern = row["route_pattern"]
                clean_pat = pattern.rstrip("/*")
                if (
                    fnmatch.fnmatch(route, pattern)
                    or fnmatch.fnmatch(route + "/", pattern)
                    or (clean_pat and (route == clean_pat or route.startswith(clean_pat + "/")))
                ):
                    matched_policy = dict(row)
                    break

            if matched_policy:
                return matched_policy

            # Fallback default policy for unmatched routes
            return {
                "policy_id": -1,
                "client_id": client_id,
                "route_pattern": route,
                "rate_limit_per_min": 60,
                "burst_threshold": 10,
                "updated_at": ""
            }

    def list_policies(self) -> list[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT p.policy_id, p.client_id, c.name as client_name, p.route_pattern,
                       p.rate_limit_per_min, p.burst_threshold, c.status as client_status, p.updated_at
                FROM policies p
                JOIN clients c ON p.client_id = c.client_id
                ORDER BY p.policy_id ASC
            """)
            return [dict(r) for r in cursor.fetchall()]

    def update_policy(self, policy_id: int, rate_limit_per_min: int, burst_threshold: Optional[int] = None) -> bool:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if burst_threshold is not None:
                cursor.execute("""
                    UPDATE policies
                    SET rate_limit_per_min = ?, burst_threshold = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE policy_id = ?
                """, (rate_limit_per_min, burst_threshold, policy_id))
            else:
                cursor.execute("""
                    UPDATE policies
                    SET rate_limit_per_min = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE policy_id = ?
                """, (rate_limit_per_min, policy_id))
            conn.commit()
            return cursor.rowcount > 0

    # --- Logging Queries ---
    def log_request(self, client_id: str, endpoint: str, http_method: str, status_code: int, latency_ms: float):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO request_logs (client_id, endpoint, http_method, status_code, latency_ms)
                VALUES (?, ?, ?, ?, ?)
            """, (client_id, endpoint, http_method, status_code, latency_ms))
            conn.commit()

    def get_sanitized_window(self, client_id: str, limit: int = 50) -> list[dict]:
        """
        Retrieves last N sanitized request logs for a client (0 PII, 0 secrets).
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT endpoint, http_method, status_code, latency_ms, timestamp
                FROM request_logs
                WHERE client_id = ?
                ORDER BY log_id DESC
                LIMIT ?
            """, (client_id, limit))
            rows = cursor.fetchall()
            return [dict(r) for r in reversed(rows)]

    # --- Incident & Governance Queries ---
    def save_incident(self, incident_id: str, client_id: str, trigger_reason: str, analysis: Any):
        """
        Saves an analyzed incident report to the database.
        `analysis` is an IncidentAnalysis Pydantic model or dict.
        """
        if hasattr(analysis, "model_dump"):
            data = analysis.model_dump()
        elif isinstance(analysis, dict):
            data = analysis
        else:
            raise ValueError("analysis must be an IncidentAnalysis instance or dict")

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO incidents
                (incident_id, client_id, trigger_reason, threat_type, severity, confidence, llm_explanation, recommended_policy, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN')
            """, (
                incident_id,
                client_id,
                trigger_reason,
                data["threat_type"],
                data["severity"],
                data["confidence"],
                data["explanation"],
                json.dumps(data["recommended_policy"]),
            ))
            conn.commit()

    def list_incidents(self, status: Optional[str] = None) -> list[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if status:
                cursor.execute("""
                    SELECT i.*, c.name as client_name
                    FROM incidents i
                    JOIN clients c ON i.client_id = c.client_id
                    WHERE i.status = ?
                    ORDER BY i.created_at DESC
                """, (status,))
            else:
                cursor.execute("""
                    SELECT i.*, c.name as client_name
                    FROM incidents i
                    JOIN clients c ON i.client_id = c.client_id
                    ORDER BY i.created_at DESC
                """)
            rows = cursor.fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["recommended_policy"] = json.loads(item["recommended_policy"])
                results.append(item)
            return results

    def get_incident(self, incident_id: str) -> Optional[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT i.*, c.name as client_name
                FROM incidents i
                JOIN clients c ON i.client_id = c.client_id
                WHERE i.incident_id = ?
            """, (incident_id,))
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            res["recommended_policy"] = json.loads(res["recommended_policy"])
            return res

    def dismiss_incident(self, incident_id: str) -> bool:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE incidents SET status = 'DISMISSED' WHERE incident_id = ?", (incident_id,))
            conn.commit()
            return cursor.rowcount > 0

    def apply_policy_diff(self, incident_id: str, admin_user: str = "admin_harsh") -> dict:
        """
        Atomically applies recommended policy diff from incident:
        Updates policies table and/or clients status, records audit trail, and marks incident APPLIED.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")

            # Fetch incident
            cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
            inc_row = cursor.fetchone()
            if not inc_row:
                raise ValueError(f"Incident {incident_id} not found")

            incident = dict(inc_row)
            rec_policy = json.loads(incident["recommended_policy"])
            client_id = incident["client_id"]
            action = rec_policy.get("action")
            route_pattern = rec_policy.get("route_pattern")
            new_limit = rec_policy.get("new_limit_per_min")

            # Fetch current client
            cursor.execute("SELECT status FROM clients WHERE client_id = ?", (client_id,))
            c_row = cursor.fetchone()
            prev_status = c_row["status"] if c_row else "ACTIVE"
            new_status = prev_status

            # Handle quarantine action
            if action in ("QUARANTINE_TOKEN", "QUARANTINE_AND_THROTTLE"):
                new_status = "QUARANTINE"
                cursor.execute("UPDATE clients SET status = 'QUARANTINE' WHERE client_id = ?", (client_id,))

            # Find matching policy
            cursor.execute("""
                SELECT * FROM policies WHERE client_id = ? AND route_pattern = ?
            """, (client_id, route_pattern))
            pol_row = cursor.fetchone()

            if pol_row:
                policy_id = pol_row["policy_id"]
                prev_rate = pol_row["rate_limit_per_min"]
                burst_th = pol_row["burst_threshold"]
            else:
                cursor.execute("SELECT * FROM policies WHERE client_id = ?", (client_id,))
                pol_row = cursor.fetchone()
                if pol_row:
                    policy_id = pol_row["policy_id"]
                    prev_rate = pol_row["rate_limit_per_min"]
                    burst_th = pol_row["burst_threshold"]
                else:
                    cursor.execute("""
                        INSERT INTO policies (client_id, route_pattern, rate_limit_per_min, burst_threshold)
                        VALUES (?, ?, 60, 10)
                    """, (client_id, route_pattern or "/v1/*"))
                    policy_id = cursor.lastrowid
                    prev_rate = 60
                    burst_th = 10

            prev_rule = {
                "rate_limit_per_min": prev_rate,
                "burst_threshold": burst_th,
                "status": prev_status,
                "route_pattern": route_pattern or pol_row["route_pattern"],
            }

            effective_new_limit = new_limit if new_limit is not None else prev_rate
            new_rule = {
                "rate_limit_per_min": effective_new_limit,
                "burst_threshold": burst_th,
                "status": new_status,
                "route_pattern": route_pattern or pol_row["route_pattern"],
            }

            # Update rate limit if specified
            if new_limit is not None:
                cursor.execute("""
                    UPDATE policies
                    SET rate_limit_per_min = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE policy_id = ?
                """, (new_limit, policy_id))

            # Record audit log
            cursor.execute("""
                INSERT INTO policy_audit_log (incident_id, policy_id, admin_user, prev_rule, new_rule)
                VALUES (?, ?, ?, ?, ?)
            """, (incident_id, policy_id, admin_user, json.dumps(prev_rule), json.dumps(new_rule)))
            audit_id = cursor.lastrowid

            # Mark incident APPLIED
            cursor.execute("UPDATE incidents SET status = 'APPLIED' WHERE incident_id = ?", (incident_id,))

            conn.commit()

            return {
                "success": True,
                "incident_id": incident_id,
                "audit_id": audit_id,
                "client_id": client_id,
                "prev_rule": prev_rule,
                "new_rule": new_rule,
            }

    def revert_policy(self, audit_id: int, admin_user: str = "admin_harsh") -> dict:
        """
        Reverts a policy change using the audit log entry.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")

            cursor.execute("SELECT * FROM policy_audit_log WHERE audit_id = ?", (audit_id,))
            audit_row = cursor.fetchone()
            if not audit_row:
                raise ValueError(f"Audit log entry {audit_id} not found")

            entry = dict(audit_row)
            prev_rule = json.loads(entry["prev_rule"])
            current_rule = json.loads(entry["new_rule"])
            policy_id = entry["policy_id"]

            cursor.execute("SELECT * FROM policies WHERE policy_id = ?", (policy_id,))
            pol_row = cursor.fetchone()
            if not pol_row:
                raise ValueError(f"Policy {policy_id} not found")

            client_id = pol_row["client_id"]

            # Revert rate limit
            cursor.execute("""
                UPDATE policies
                SET rate_limit_per_min = ?, updated_at = CURRENT_TIMESTAMP
                WHERE policy_id = ?
            """, (prev_rule["rate_limit_per_min"], policy_id))

            # Revert status if changed
            if prev_rule.get("status") and prev_rule["status"] != current_rule.get("status"):
                cursor.execute("UPDATE clients SET status = ? WHERE client_id = ?", (prev_rule["status"], client_id))

            # Insert audit record for revert
            cursor.execute("""
                INSERT INTO policy_audit_log (incident_id, policy_id, admin_user, prev_rule, new_rule)
                VALUES (?, ?, ?, ?, ?)
            """, (entry["incident_id"], policy_id, admin_user, json.dumps(current_rule), json.dumps(prev_rule)))
            new_audit_id = cursor.lastrowid

            conn.commit()

            return {
                "success": True,
                "reverted_audit_id": audit_id,
                "new_audit_id": new_audit_id,
                "restored_rule": prev_rule,
            }

    def list_audit_logs(self, limit: int = 50) -> list[dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT a.audit_id, a.incident_id, a.policy_id, a.admin_user,
                       a.prev_rule, a.new_rule, a.applied_at, p.client_id, p.route_pattern
                FROM policy_audit_log a
                JOIN policies p ON a.policy_id = p.policy_id
                ORDER BY a.audit_id DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["prev_rule"] = json.loads(item["prev_rule"])
                item["new_rule"] = json.loads(item["new_rule"])
                results.append(item)
            return results

    # --- Telemetry & Dashboard Stats ---
    def get_telemetry_stats(self) -> dict:
        with self.get_connection() as conn:
            cursor = conn.cursor()

            cursor.execute("SELECT COUNT(*) as total FROM request_logs")
            total_reqs = cursor.fetchone()["total"]

            cursor.execute("""
                SELECT
                    SUM(CASE WHEN status_code IN (401, 403, 429) THEN 1 ELSE 0 END) as blocked_total,
                    SUM(CASE WHEN status_code = 200 THEN 1 ELSE 0 END) as ok_200,
                    SUM(CASE WHEN status_code = 401 THEN 1 ELSE 0 END) as unauth_401,
                    SUM(CASE WHEN status_code = 403 THEN 1 ELSE 0 END) as forbidden_403,
                    SUM(CASE WHEN status_code = 404 THEN 1 ELSE 0 END) as not_found_404,
                    SUM(CASE WHEN status_code = 429 THEN 1 ELSE 0 END) as throttled_429,
                    AVG(latency_ms) as avg_latency
                FROM request_logs
            """)
            stats_row = cursor.fetchone()
            blocked_total = stats_row["blocked_total"] or 0
            ok_200 = stats_row["ok_200"] or 0
            unauth_401 = stats_row["unauth_401"] or 0
            forbidden_403 = stats_row["forbidden_403"] or 0
            not_found_404 = stats_row["not_found_404"] or 0
            throttled_429 = stats_row["throttled_429"] or 0
            avg_latency = round(stats_row["avg_latency"] or 0.0, 2)

            cursor.execute("""
                SELECT latency_ms FROM request_logs ORDER BY latency_ms ASC
            """)
            latencies = [r["latency_ms"] for r in cursor.fetchall()]
            p95_latency = 0.0
            if latencies:
                idx = int(len(latencies) * 0.95)
                p95_latency = round(latencies[min(idx, len(latencies) - 1)], 2)

            cursor.execute("""
                SELECT
                    COUNT(*) as open_count,
                    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) as critical_count
                FROM incidents WHERE status = 'OPEN'
            """)
            inc_counts = cursor.fetchone()
            open_incidents = inc_counts["open_count"] or 0
            critical_incidents = inc_counts["critical_count"] or 0

            cursor.execute("""
                SELECT log_id, client_id, endpoint, http_method, status_code, latency_ms, timestamp
                FROM request_logs
                ORDER BY log_id DESC
                LIMIT 20
            """)
            recent_logs = [dict(r) for r in cursor.fetchall()]

            status_dist = {
                "200": ok_200,
                "401": unauth_401,
                "403": forbidden_403,
                "404": not_found_404,
                "429": throttled_429,
            }

            return {
                "total_requests": total_reqs,
                "blocked_requests": blocked_total,
                "blocked_rate": round((blocked_total / total_reqs * 100), 2) if total_reqs > 0 else 0.0,
                "mean_proxy_overhead_ms": avg_latency,
                "p95_overhead_ms": p95_latency,
                "open_incidents": open_incidents,
                "critical_incidents": critical_incidents,
                "status_distribution": status_dist,
                "recent_logs": recent_logs,
            }
