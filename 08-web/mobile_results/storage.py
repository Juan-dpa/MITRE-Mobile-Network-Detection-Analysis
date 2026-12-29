"""Persistencia local de corridas Mobile y consultas de solo lectura para la web.

La base de datos contiene métricas y referencias a evidencia. Los PCAP y logs
permanecen en sus carpetas originales, identificados por su SHA-256.
"""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path


SCHEMA_VERSION = 1
SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('catalog', 'results')),
    status TEXT NOT NULL CHECK (status IN ('catalog', 'report_validated')),
    imported_at TEXT NOT NULL,
    source_fingerprint TEXT NOT NULL UNIQUE,
    results_root TEXT,
    attack_count INTEGER NOT NULL CHECK (attack_count > 0),
    benign_count INTEGER NOT NULL CHECK (benign_count > 0),
    benign_flow_total INTEGER NOT NULL CHECK (benign_flow_total > 0),
    motors_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (run_id, kind)
);
CREATE TABLE IF NOT EXISTS captures (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    pcap_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ataque', 'benigno')),
    category TEXT NOT NULL,
    path TEXT NOT NULL,
    pcap_name TEXT NOT NULL,
    stem TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    sha256 TEXT,
    editorial_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (run_id, pcap_id),
    UNIQUE (run_id, kind, stem)
);
CREATE TABLE IF NOT EXISTS capture_techniques (
    run_id TEXT NOT NULL,
    pcap_id TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('principal', 'colateral')),
    PRIMARY KEY (run_id, pcap_id, technique_id, role),
    FOREIGN KEY (run_id, pcap_id) REFERENCES captures(run_id, pcap_id)
);
CREATE TABLE IF NOT EXISTS techniques (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    technique_id TEXT NOT NULL,
    editorial_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (run_id, technique_id)
);
CREATE TABLE IF NOT EXISTS rulesets (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    members_json TEXT NOT NULL,
    editorial_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (run_id, code)
);
CREATE TABLE IF NOT EXISTS replays (
    run_id TEXT NOT NULL,
    motor TEXT NOT NULL,
    rs TEXT NOT NULL,
    pcap_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status = 'processed'),
    log_path TEXT NOT NULL,
    log_sha256 TEXT NOT NULL,
    PRIMARY KEY (run_id, motor, rs, pcap_id),
    FOREIGN KEY (run_id, pcap_id) REFERENCES captures(run_id, pcap_id),
    FOREIGN KEY (run_id, rs) REFERENCES rulesets(run_id, code)
);
CREATE TABLE IF NOT EXISTS attack_results (
    run_id TEXT NOT NULL,
    motor TEXT NOT NULL,
    rs TEXT NOT NULL,
    pcap_id TEXT NOT NULL,
    bucket TEXT NOT NULL CHECK (bucket IN ('exact', 'cumulative')),
    priority TEXT NOT NULL CHECK (priority IN ('any', '1', '2', '3', '4')),
    alerts INTEGER NOT NULL CHECK (alerts >= 0),
    distinct_alerts_per_flow INTEGER NOT NULL CHECK (distinct_alerts_per_flow >= 0),
    unique_signatures INTEGER NOT NULL CHECK (unique_signatures >= 0),
    alerted_flows INTEGER NOT NULL CHECK (alerted_flows >= 0),
    sid_counts_json TEXT NOT NULL,
    PRIMARY KEY (run_id, motor, rs, pcap_id, bucket, priority),
    FOREIGN KEY (run_id, motor, rs, pcap_id)
        REFERENCES replays(run_id, motor, rs, pcap_id)
);
CREATE TABLE IF NOT EXISTS benign_results (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    motor TEXT NOT NULL,
    rs TEXT NOT NULL,
    bucket TEXT NOT NULL CHECK (bucket IN ('exact', 'cumulative')),
    priority TEXT NOT NULL CHECK (priority IN ('any', '1', '2', '3', '4')),
    alerts INTEGER NOT NULL CHECK (alerts >= 0),
    distinct_alerts_per_flow INTEGER NOT NULL CHECK (distinct_alerts_per_flow >= 0),
    unique_signatures INTEGER NOT NULL CHECK (unique_signatures >= 0),
    alerted_flows INTEGER NOT NULL CHECK (alerted_flows >= 0),
    total_flows INTEGER NOT NULL CHECK (total_flows > 0),
    sid_counts_json TEXT NOT NULL,
    PRIMARY KEY (run_id, motor, rs, bucket, priority),
    FOREIGN KEY (run_id, rs) REFERENCES rulesets(run_id, code)
);
CREATE INDEX IF NOT EXISTS idx_attack_lookup
    ON attack_results(run_id, motor, rs, bucket, priority);
CREATE INDEX IF NOT EXISTS idx_capture_kind ON captures(run_id, kind);
"""


class Database:
    """Repositorio SQLite; las operaciones de escritura son exclusivas del importador."""

    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
        finally:
            connection.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()

    def _query(self, sql, params=()):
        if not self.path.is_file():
            return []
        with self.connect() as connection:
            return [dict(row) for row in connection.execute(sql, params)]

    def runs(self):
        rows = self._query("SELECT * FROM runs ORDER BY imported_at DESC, id DESC")
        for row in rows:
            row["motors"] = json.loads(row.pop("motors_json"))
        return rows

    def run(self, run_id):
        rows = self._query("SELECT * FROM runs WHERE id = ?", (run_id,))
        if not rows:
            return None
        row = rows[0]
        row["motors"] = json.loads(row.pop("motors_json"))
        return row

    def motors(self, run_id):
        run = self.run(run_id)
        return run["motors"] if run else []

    def sources(self, run_id):
        return self._query("SELECT kind, path, sha256 FROM sources WHERE run_id = ? ORDER BY kind", (run_id,))

    def captures(self, run_id, kind=None):
        where = "WHERE c.run_id = ?"
        params = [run_id]
        if kind is not None:
            if kind not in {"ataque", "benigno"}:
                raise ValueError(f"Tipo de PCAP desconocido: {kind}")
            where += " AND c.kind = ?"
            params.append(kind)
        rows = self._query(
            "SELECT c.* FROM captures c " + where + " ORDER BY c.kind, c.pcap_name", params
        )
        techniques = self._query(
            "SELECT pcap_id, technique_id, role FROM capture_techniques WHERE run_id = ?",
            (run_id,),
        )
        by_pcap = {}
        for technique in techniques:
            by_pcap.setdefault(technique["pcap_id"], []).append(technique)
        for row in rows:
            row["editorial"] = json.loads(row.pop("editorial_json"))
            row["techniques"] = by_pcap.get(row["pcap_id"], [])
        return rows

    def techniques(self, run_id):
        rows = self._query(
            "SELECT technique_id, editorial_json FROM techniques WHERE run_id = ? ORDER BY technique_id",
            (run_id,),
        )
        for row in rows:
            row["editorial"] = json.loads(row.pop("editorial_json"))
        return rows

    def rulesets(self, run_id):
        rows = self._query(
            "SELECT code, members_json, editorial_json FROM rulesets WHERE run_id = ? ORDER BY code",
            (run_id,),
        )
        for row in rows:
            row["members"] = json.loads(row.pop("members_json"))
            row["editorial"] = json.loads(row.pop("editorial_json"))
        return rows

    def replays(self, run_id, motor=None, rs=None):
        where = ["run_id = ?"]
        params = [run_id]
        for field, value in (("motor", motor), ("rs", rs)):
            if value is not None:
                where.append(f"{field} = ?")
                params.append(value)
        return self._query(
            "SELECT * FROM replays WHERE " + " AND ".join(where) + " ORDER BY motor, rs, pcap_id", params
        )

    def attack_results(self, run_id, motor, rs, priority=4, bucket="cumulative"):
        rows = self._query(
            "SELECT a.*, c.pcap_name, c.path, c.sha256 FROM attack_results a "
            "JOIN captures c ON c.run_id = a.run_id AND c.pcap_id = a.pcap_id "
            "WHERE a.run_id = ? AND a.motor = ? AND a.rs = ? AND a.priority = ? "
            "AND a.bucket = ? ORDER BY c.pcap_name",
            (run_id, motor, rs, str(priority), bucket),
        )
        for row in rows:
            row["sid_counts"] = json.loads(row.pop("sid_counts_json"))
        return rows

    def benign_results(self, run_id, motor, rs, priority=4, bucket="cumulative"):
        rows = self._query(
            "SELECT * FROM benign_results WHERE run_id = ? AND motor = ? AND rs = ? "
            "AND priority = ? AND bucket = ?",
            (run_id, motor, rs, str(priority), bucket),
        )
        if not rows:
            return None
        row = rows[0]
        row["sid_counts"] = json.loads(row.pop("sid_counts_json"))
        return row
