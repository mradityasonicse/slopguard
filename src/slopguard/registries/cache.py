"""Local SQLite TTL cache for PyPI/npm metadata."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

from slopguard.models import Ecosystem, HookFinding, RegistryMetadata


class RegistryCache:
    def __init__(self, db_path: Path | None = None, ttl_seconds: int = 21600) -> None:
        self.ttl_seconds = ttl_seconds
        self._mem: dict[tuple[str, str], tuple[float, str]] = {}
        self.db_path: Path | None = None

        candidates: list[Path] = []
        if db_path is not None:
            candidates.append(db_path)
        else:
            env_dir = os.getenv("SLOPGUARD_CACHE_DIR", "").strip()
            if env_dir:
                candidates.append(Path(env_dir) / "cache.db")
            candidates.append(Path.home() / ".cache" / "slopguard" / "cache.db")
            candidates.append(Path(tempfile.gettempdir()) / "slopguard" / "cache.db")

        for candidate in candidates:
            try:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                self.db_path = candidate
                self._init_db()
                break
            except (OSError, sqlite3.Error):
                self.db_path = None
                continue

    def _init_db(self) -> None:
        if self.db_path is None:
            return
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

    def _decode(self, payload: str) -> RegistryMetadata:
        raw = json.loads(payload)
        findings = [HookFinding(**f) for f in raw.pop("sdist_findings", [])]
        raw["ecosystem"] = Ecosystem(raw["ecosystem"])
        return RegistryMetadata(**raw, sdist_findings=findings)

    def get(self, ecosystem: Ecosystem, name: str) -> RegistryMetadata | None:
        if self.ttl_seconds <= 0:
            return None
        key = name.lower().strip()
        if self.db_path is None:
            item = self._mem.get((ecosystem.value, key))
            if not item or (time.time() - item[0]) > self.ttl_seconds:
                return None
            return self._decode(item[1])
        try:
            with sqlite3.connect(self.db_path) as conn:
                row = conn.execute(
                    "SELECT fetched_at, payload FROM registry_cache WHERE ecosystem = ? AND name = ?",
                    (ecosystem.value, key),
                ).fetchone()
        except sqlite3.Error:
            return None
        if not row:
            return None
        fetched_at, payload = row
        if (time.time() - float(fetched_at)) > self.ttl_seconds:
            return None
        return self._decode(payload)

    def set(self, meta: RegistryMetadata) -> None:
        if self.ttl_seconds <= 0 or meta.fetch_error:
            return
        data = asdict(meta)
        data["ecosystem"] = meta.ecosystem.value
        encoded = json.dumps(data)
        key = meta.name.lower().strip()
        if self.db_path is None:
            self._mem[(meta.ecosystem.value, key)] = (time.time(), encoded)
            return
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO registry_cache (ecosystem, name, fetched_at, payload)
                    VALUES (?, ?, ?, ?)
                    """,
                    (meta.ecosystem.value, key, time.time(), encoded),
                )
        except sqlite3.Error:
            self._mem[(meta.ecosystem.value, key)] = (time.time(), encoded)
