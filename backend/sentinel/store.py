"""Non-persistent local SQLite WAL store for events, alerts, chains, proposals, and settings."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from sentinel.models import (
    Alert,
    AnalysisResult,
    AttackChain,
    RuleProposal,
    SentinelConfig,
    TelemetryEvent,
)


class SentinelStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                pid INTEGER,
                ppid INTEGER,
                process_name TEXT,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_events_ts ON events(timestamp);

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                event_id TEXT NOT NULL,
                chain_id TEXT,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(timestamp);

            CREATE TABLE IF NOT EXISTS chains (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS analyses (
                chain_id TEXT PRIMARY KEY,
                analyzed_at TEXT NOT NULL,
                payload TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rule_proposals (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                chain_id TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                status TEXT NOT NULL,
                payload TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kv_store (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # ── Events ───────────────────────────────────────────────────────────────

    def add_event(self, event: TelemetryEvent) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO events(id, timestamp, event_type, pid, ppid, process_name, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                event.id,
                event.timestamp,
                event.event_type,
                event.pid,
                event.ppid,
                event.process_name,
                event.model_dump_json(),
            ),
        )
        self._conn.commit()

    def list_events(self, limit: int = 200) -> List[TelemetryEvent]:
        rows = self._conn.execute(
            "SELECT payload FROM events ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [TelemetryEvent.model_validate_json(r["payload"]) for r in rows]

    def get_events_by_ids(self, event_ids: List[str]) -> List[TelemetryEvent]:
        if not event_ids:
            return []
        placeholders = ",".join("?" for _ in event_ids)
        rows = self._conn.execute(
            f"SELECT payload FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
            event_ids,
        ).fetchall()
        return [TelemetryEvent.model_validate_json(r["payload"]) for r in rows]

    # ── Alerts ───────────────────────────────────────────────────────────────

    def add_alert(self, alert: Alert) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO alerts(id, timestamp, rule_id, severity, event_id, chain_id, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                alert.id,
                alert.timestamp,
                alert.rule_id,
                alert.severity,
                alert.event_id,
                alert.chain_id,
                alert.model_dump_json(),
            ),
        )
        self._conn.commit()

    def list_alerts(self, limit: int = 100) -> List[Alert]:
        rows = self._conn.execute(
            "SELECT payload FROM alerts ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [Alert.model_validate_json(r["payload"]) for r in rows]

    # ── Chains & Analyses ────────────────────────────────────────────────────

    def save_chain(self, chain: AttackChain) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO chains(id, created_at, severity, payload) VALUES (?, ?, ?, ?)",
            (chain.id, chain.created_at, chain.severity, chain.model_dump_json()),
        )
        self._conn.commit()

    def get_chain(self, chain_id: str) -> Optional[AttackChain]:
        row = self._conn.execute("SELECT payload FROM chains WHERE id = ?", (chain_id,)).fetchone()
        return AttackChain.model_validate_json(row["payload"]) if row else None

    def list_chains(self, limit: int = 50) -> List[AttackChain]:
        rows = self._conn.execute(
            "SELECT payload FROM chains ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [AttackChain.model_validate_json(r["payload"]) for r in rows]

    def save_analysis(self, result: AnalysisResult) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO analyses(chain_id, analyzed_at, payload) VALUES (?, ?, ?, )".replace(", )", ")"),
            (result.chain_id, result.analyzed_at, result.model_dump_json()),
        )
        self._conn.commit()

    def get_analysis(self, chain_id: str) -> Optional[AnalysisResult]:
        row = self._conn.execute("SELECT payload FROM analyses WHERE chain_id = ?", (chain_id,)).fetchone()
        return AnalysisResult.model_validate_json(row["payload"]) if row else None

    # ── Rule Proposals ───────────────────────────────────────────────────────

    def save_proposal(self, proposal: RuleProposal) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO rule_proposals(id, created_at, chain_id, rule_id, status, payload) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                proposal.id,
                proposal.created_at,
                proposal.chain_id,
                proposal.rule_id,
                proposal.status,
                proposal.model_dump_json(),
            ),
        )
        self._conn.commit()

    def get_proposal(self, proposal_id: str) -> Optional[RuleProposal]:
        row = self._conn.execute("SELECT payload FROM rule_proposals WHERE id = ?", (proposal_id,)).fetchone()
        return RuleProposal.model_validate_json(row["payload"]) if row else None

    def list_proposals(self, status: Optional[str] = None) -> List[RuleProposal]:
        if status:
            rows = self._conn.execute(
                "SELECT payload FROM rule_proposals WHERE status = ? ORDER BY created_at DESC",
                (status,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT payload FROM rule_proposals ORDER BY created_at DESC"
            ).fetchall()
        return [RuleProposal.model_validate_json(r["payload"]) for r in rows]

    # ── Config & Active Threat Model ─────────────────────────────────────────

    def get_config(self) -> SentinelConfig:
        row = self._conn.execute("SELECT value FROM kv_store WHERE key = 'config'").fetchone()
        if not row:
            return SentinelConfig()
        return SentinelConfig.model_validate_json(row["value"])

    def save_config(self, cfg: SentinelConfig) -> SentinelConfig:
        self._conn.execute(
            "INSERT OR REPLACE INTO kv_store(key, value) VALUES ('config', ?)",
            (cfg.model_dump_json(),),
        )
        self._conn.commit()
        return cfg

    def get_threat_model(self) -> Optional[Dict[str, Any]]:
        row = self._conn.execute("SELECT value FROM kv_store WHERE key = 'threat_model'").fetchone()
        return json.loads(row["value"]) if row else None

    def save_threat_model(self, doc: Dict[str, Any]) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO kv_store(key, value) VALUES ('threat_model', ?)",
            (json.dumps(doc, ensure_ascii=False),),
        )
        self._conn.commit()

    def clear_runtime_data(self) -> None:
        """Clear runtime events/alerts/chains/analyses/proposals while keeping config & linked TM."""
        self._conn.executescript(
            """
            DELETE FROM events;
            DELETE FROM alerts;
            DELETE FROM chains;
            DELETE FROM analyses;
            DELETE FROM rule_proposals;
            """
        )
        self._conn.commit()
