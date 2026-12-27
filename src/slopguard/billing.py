"""SQLite-backed API key management, tiered daily quotas, and signed payment webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

KEY_PREFIX = "sg_live_"
STRIPE_TOLERANCE_SECONDS = 300


@dataclass(frozen=True)
class PlanSpec:
    id: str
    name: str
    price_inr_monthly: int
    price_usd_monthly: int
    daily_limit: int
    features: tuple[str, ...]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "price_inr_monthly": self.price_inr_monthly,
            "price_usd_monthly": self.price_usd_monthly,
            "daily_limit": self.daily_limit,
            "features": list(self.features),
            "checkout_urls": {
                "razorpay": os.getenv(f"RAZORPAY_{self.id.upper()}_URL", "").strip() or None,
                "stripe": os.getenv(f"STRIPE_{self.id.upper()}_URL", "").strip() or None,
            },
        }


PLANS: dict[str, PlanSpec] = {
    "free": PlanSpec(
        id="free",
        name="Free",
        price_inr_monthly=0,
        price_usd_monthly=0,
        daily_limit=25,
        features=(
            "25 API scans per day",
            "PyPI & npm slopsquatting verification",
            "Safe static setup.py & postinstall inspection",
        ),
    ),
    "pro": PlanSpec(
        id="pro",
        name="Pro",
        price_inr_monthly=799,
        price_usd_monthly=9,
        daily_limit=2500,
        features=(
            "2,500 API scans per day",
            "Dedicated CI/CD & MCP API key",
            "SARIF export for GitHub Code Scanning",
            "Priority registry refresh",
        ),
    ),
    "team": PlanSpec(
        id="team",
        name="Team",
        price_inr_monthly=2999,
        price_usd_monthly=39,
        daily_limit=25000,
        features=(
            "25,000 API scans per day",
            "Multi-repo CI/CD & agent policy keys",
            "Priority support & onboarding",
        ),
    ),
}


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key() -> str:
    return f"{KEY_PREFIX}{secrets.token_hex(24)}"


def current_utc_day() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def seconds_until_utc_midnight() -> int:
    now = datetime.now(UTC)
    tomorrow = datetime(now.year, now.month, now.day, tzinfo=UTC).timestamp() + 86400
    return max(1, int(tomorrow - now.timestamp()))


def default_billing_db_path() -> Path:
    configured = os.getenv("SLOPGUARD_BILLING_DB", "").strip()
    if configured:
        return Path(configured).expanduser()
    if os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
        return Path(tempfile.gettempdir()) / "slopguard_billing.db"
    return Path.home() / ".cache" / "slopguard" / "billing.db"


class BillingStore:
    """Thread-safe SQLite store for hashed API keys, daily usage counters, and webhook idempotency."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._lock = threading.Lock()
        self._memory_conn: sqlite3.Connection | None = None
        if db_path == ":memory:":
            self._path: Path | None = None
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn = conn
            self._init_schema(conn)
            return

        target = Path(db_path) if db_path is not None else default_billing_db_path()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(target), check_same_thread=False)
            self._init_schema(conn)
            conn.close()
            self._path = target
        except OSError:
            self._path = None
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn = conn
            self._init_schema(conn)

    def _connect(self) -> sqlite3.Connection:
        if self._memory_conn is not None:
            return self._memory_conn
        assert self._path is not None
        return sqlite3.connect(str(self._path), check_same_thread=False)

    def _close_if_ephemeral(self, conn: sqlite3.Connection) -> None:
        if self._memory_conn is None:
            conn.close()

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_keys (
                key_hash TEXT PRIMARY KEY,
                key_prefix TEXT NOT NULL,
                email TEXT NOT NULL,
                plan TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'manual',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_usage (
                subject TEXT NOT NULL,
                day TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (subject, day)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS webhook_events (
                event_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                email TEXT NOT NULL,
                plan TEXT NOT NULL,
                processed_at TEXT NOT NULL
            )
            """
        )
        conn.commit()

    def issue_key(self, *, email: str, plan: str, provider: str = "manual") -> dict[str, Any]:
        if plan not in PLANS or plan == "free":
            raise ValueError(f"Unsupported paid plan: {plan!r}. Expected 'pro' or 'team'.")
        clean_email = email.strip().lower()
        if not clean_email or "@" not in clean_email:
            raise ValueError("A valid customer email is required.")

        raw_key = generate_api_key()
        key_hash = hash_api_key(raw_key)
        prefix = raw_key[:14]
        now_iso = datetime.now(UTC).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO api_keys (key_hash, key_prefix, email, plan, provider, active, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (key_hash, prefix, clean_email, plan, provider, now_iso),
                )
                conn.commit()
            finally:
                self._close_if_ephemeral(conn)

        return {
            "api_key": raw_key,
            "key_prefix": prefix,
            "email": clean_email,
            "plan": plan,
            "daily_limit": PLANS[plan].daily_limit,
            "provider": provider,
            "created_at": now_iso,
        }

    def revoke_by_prefix(self, key_prefix: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE api_keys SET active = 0 WHERE key_prefix = ? AND active = 1",
                    (key_prefix.strip(),),
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                self._close_if_ephemeral(conn)

    def lookup_key(self, raw_key: str) -> dict[str, Any] | None:
        if not raw_key or not raw_key.startswith(KEY_PREFIX):
            return None
        candidate_hash = hash_api_key(raw_key)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT key_hash, key_prefix, email, plan, provider, active, created_at "
                    "FROM api_keys WHERE key_hash = ?",
                    (candidate_hash,),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        if not row:
            return None
        stored_hash, prefix, email, plan, provider, active, created_at = row
        if not hmac.compare_digest(stored_hash, candidate_hash) or not active:
            return None
        return {
            "subject": f"key:{prefix}",
            "key_prefix": prefix,
            "email": email,
            "plan": plan if plan in PLANS else "pro",
            "provider": provider,
            "created_at": created_at,
        }

    def consume_quota(self, *, subject: str, plan: str, day: str | None = None) -> tuple[bool, int, int]:
        """Atomically check and increment daily usage.

        Returns ``(allowed, limit, remaining)``.
        """
        spec = PLANS.get(plan, PLANS["free"])
        today = day or current_utc_day()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT count FROM daily_usage WHERE subject = ? AND day = ?",
                    (subject, today),
                ).fetchone()
                used = int(row[0]) if row else 0
                if used >= spec.daily_limit:
                    return False, spec.daily_limit, 0
                new_count = used + 1
                conn.execute(
                    """
                    INSERT INTO daily_usage (subject, day, count) VALUES (?, ?, ?)
                    ON CONFLICT(subject, day) DO UPDATE SET count = excluded.count
                    """,
                    (subject, today, new_count),
                )
                conn.commit()
                return True, spec.daily_limit, max(0, spec.daily_limit - new_count)
            finally:
                self._close_if_ephemeral(conn)

    def get_usage(self, *, subject: str, plan: str, day: str | None = None) -> dict[str, Any]:
        spec = PLANS.get(plan, PLANS["free"])
        today = day or current_utc_day()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT count FROM daily_usage WHERE subject = ? AND day = ?",
                    (subject, today),
                ).fetchone()
            finally:
                self._close_if_ephemeral(conn)
        used = int(row[0]) if row else 0
        return {
            "plan": spec.id,
            "day": today,
            "daily_limit": spec.daily_limit,
            "used_today": used,
            "remaining": max(0, spec.daily_limit - used),
        }

    def record_webhook_and_issue(
        self,
        *,
        event_id: str,
        provider: str,
        email: str,
        plan: str,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Atomically and idempotently record a verified payment webhook and issue a paid API key.

        Returns ``(newly_processed, issued_key_dict_or_none)``.
        """
        if not event_id:
            raise ValueError("Webhook event_id is required for idempotency.")
        if plan not in PLANS or plan == "free":
            raise ValueError(f"Unsupported paid plan: {plan!r}. Expected 'pro' or 'team'.")
        clean_email = email.strip().lower()
        if not clean_email or "@" not in clean_email:
            raise ValueError("A valid customer email is required.")

        raw_key = generate_api_key()
        key_hash = hash_api_key(raw_key)
        prefix = raw_key[:14]
        now_iso = datetime.now(UTC).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO webhook_events (event_id, provider, key_prefix, email, plan, processed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (event_id, provider, prefix, clean_email, plan, now_iso),
                )
                if cur.rowcount == 0:
                    conn.rollback()
                    return False, None
                conn.execute(
                    """
                    INSERT INTO api_keys (key_hash, key_prefix, email, plan, provider, active, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (key_hash, prefix, clean_email, plan, provider, now_iso),
                )
                conn.commit()
            finally:
                self._close_if_ephemeral(conn)

        return True, {
            "api_key": raw_key,
            "key_prefix": prefix,
            "email": clean_email,
            "plan": plan,
            "daily_limit": PLANS[plan].daily_limit,
            "provider": provider,
            "created_at": now_iso,
        }


def verify_razorpay_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
    if not raw_body or not signature_header or not secret:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def verify_stripe_signature(
    raw_body: bytes,
    signature_header: str,
    secret: str,
    *,
    now: float | None = None,
    tolerance_seconds: int = STRIPE_TOLERANCE_SECONDS,
) -> tuple[bool, str]:
    """Verify Stripe ``Stripe-Signature`` header with replay-window protection."""
    if not raw_body or not signature_header or not secret:
        return False, "Missing signature or secret"

    timestamp: str | None = None
    v1_signatures: list[str] = []
    for part in signature_header.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "t":
            timestamp = v
        elif k == "v1":
            v1_signatures.append(v)

    if not timestamp or not v1_signatures:
        return False, "Malformed Stripe-Signature header"
    try:
        ts_val = int(timestamp)
    except ValueError:
        return False, "Invalid Stripe signature timestamp"

    current = now if now is not None else time.time()
    if abs(current - ts_val) > tolerance_seconds:
        return False, "Stripe signature timestamp outside tolerance window"

    signed_payload = f"{timestamp}.".encode() + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    if any(hmac.compare_digest(expected, candidate) for candidate in v1_signatures):
        return True, ""
    return False, "Invalid Stripe signature"


def _safe_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def parse_razorpay_payment_event(payload: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return ``(event_id, email, plan)`` for paid Razorpay events, else ``None``."""
    event = str(payload.get("event", ""))
    if event not in {"payment.captured", "subscription.charged", "order.paid"}:
        return None
    payload_obj = payload.get("payload")
    payment_obj = payload_obj.get("payment") if isinstance(payload_obj, dict) else None
    entity = payment_obj.get("entity") if isinstance(payment_obj, dict) else None
    if not isinstance(entity, dict):
        return None
    event_id = str(entity.get("id") or payload.get("id") or "").strip()
    email = str(entity.get("email") or "").strip().lower()
    notes = entity.get("notes") if isinstance(entity.get("notes"), dict) else {}
    plan = str(notes.get("plan") or "").strip().lower()
    if plan not in {"pro", "team"}:
        amount_paise = _safe_int(entity.get("amount"))
        plan = "team" if amount_paise >= PLANS["team"].price_inr_monthly * 100 else "pro"
    if not event_id or not email or "@" not in email:
        return None
    return event_id, email, plan


def parse_stripe_payment_event(payload: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return ``(event_id, email, plan)`` for paid Stripe events, else ``None``."""
    event_type = str(payload.get("type", ""))
    if event_type not in {"checkout.session.completed", "invoice.paid"}:
        return None
    event_id = str(payload.get("id") or "").strip()
    data_obj = payload.get("data")
    obj = data_obj.get("object") if isinstance(data_obj, dict) else None
    if not isinstance(obj, dict):
        return None
    customer_details = obj.get("customer_details") if isinstance(obj.get("customer_details"), dict) else {}
    email = str(customer_details.get("email") or obj.get("customer_email") or "").strip().lower()
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    plan = str(metadata.get("plan") or "").strip().lower()
    if plan not in {"pro", "team"}:
        amount_cents = _safe_int(obj.get("amount_total") or obj.get("amount_paid"))
        plan = "team" if amount_cents >= PLANS["team"].price_usd_monthly * 100 else "pro"
    if not event_id or not email or "@" not in email:
        return None
    return event_id, email, plan


def parse_json_body(raw_body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object payload")
    return data
