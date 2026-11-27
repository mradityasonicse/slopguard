"""Local SQLite TTL cache for PyPI/npm metadata."""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path

from slopguard.models import Ecosystem, HookFinding, RegistryMetadata


class RegistryCache:
    def __init__(self, db_path: Path | None = None, ttl_seconds: int = 21600) -> None:
        self.ttl_seconds = ttl_seconds
        self.db_path = db_path or (Path.home() / ".cache" / "slopguard" / "cache.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_cache (
                    ecosystem TEXT NOT NULL,
                    name TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (ecosystem, name)
                )
                """
            )

    def get(self, ecosystem: Ecosystem, name: str) -> RegistryMetadata | None:
        if self.ttl_seconds <= 0:
            return None
        key = name.lower().strip()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT fetched_at, payload FROM registry_cache WHERE ecosystem = ? AND name = ?",
                (ecosystem.value, key),
            ).fetchone()
        if not row:
            return None
        fetched_at, payload = row
        if (time.time() - float(fetched_at)) > self.ttl_seconds:
            return None
        raw = json.loads(payload)
        findings = [HookFinding(**f) for f in raw.pop("sdist_findings", [])]
        raw["ecosystem"] = Ecosystem(raw["ecosystem"])
        return RegistryMetadata(**raw, sdist_findings=findings)

    def set(self, meta: RegistryMetadata) -> None:
        if self.ttl_seconds <= 0 or meta.fetch_error:
            return
        data = asdict(meta)
        data["ecosystem"] = meta.ecosystem.value
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO registry_cache (ecosystem, name, fetched_at, payload)
                VALUES (?, ?, ?, ?)
                """,
                (meta.ecosystem.value, meta.name.lower().strip(), time.time(), json.dumps(data)),
            )
