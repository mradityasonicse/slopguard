"""Tests for SlopGuard Pro API key auth, daily quotas, and signed Razorpay/Stripe webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time

from fastapi.testclient import TestClient

from slopguard.billing import PLANS, BillingStore
from slopguard.server import create_app


def _make_razorpay_sig(body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _make_stripe_sig(body: bytes, secret: str, ts: int) -> str:
    signed = f"{ts}.".encode() + body
    sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def test_api_key_stored_hashed_only(tmp_path) -> None:
    db = tmp_path / "billing.db"
    store = BillingStore(db_path=db)
    issued = store.issue_key(email="Buyer@Example.com", plan="pro", provider="admin")
    raw_key = issued["api_key"]
    assert raw_key.startswith("sg_live_")
    assert issued["email"] == "buyer@example.com"

    # Plaintext key must never appear in SQLite.
    conn = sqlite3.connect(str(db))
    rows = conn.execute("SELECT key_hash, key_prefix FROM api_keys").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] != raw_key
    assert raw_key not in rows[0][0]
    assert rows[0][1] == issued["key_prefix"]

    looked_up = store.lookup_key(raw_key)
    assert looked_up is not None
    assert looked_up["plan"] == "pro"
    assert store.lookup_key("sg_live_invalid") is None


def test_plans_and_checkout_link_endpoints(monkeypatch) -> None:
    monkeypatch.setenv("RAZORPAY_PRO_URL", "https://rzp.io/l/slopguard-pro-test")
    monkeypatch.delenv("STRIPE_PRO_URL", raising=False)
    app = create_app(public_mode=True, billing_store=BillingStore(":memory:"))
    client = TestClient(app)

    res = client.get("/api/plans")
    assert res.status_code == 200
    data = res.json()
    assert [p["id"] for p in data["plans"]] == ["free", "pro", "team"]
    pro = data["plans"][1]
    assert pro["checkout_urls"]["razorpay"] == "https://rzp.io/l/slopguard-pro-test"
    assert pro["checkout_urls"]["stripe"] is None

    ok_link = client.post("/api/billing/checkout-link", json={"plan": "pro", "provider": "razorpay"})
    assert ok_link.status_code == 200
    assert ok_link.json()["checkout_url"] == "https://rzp.io/l/slopguard-pro-test"

    missing_link = client.post("/api/billing/checkout-link", json={"plan": "pro", "provider": "stripe"})
    assert missing_link.status_code == 503


def test_admin_key_issue_and_revoke_fail_closed(monkeypatch) -> None:
    store = BillingStore(":memory:")
    client = TestClient(create_app(public_mode=True, billing_store=store))

    monkeypatch.delenv("SLOPGUARD_ADMIN_SECRET", raising=False)
    assert client.post("/api/billing/keys", json={"email": "a@b.com", "plan": "pro"}).status_code == 503

    monkeypatch.setenv("SLOPGUARD_ADMIN_SECRET", "top-secret-admin")
    assert (
        client.post(
            "/api/billing/keys",
            json={"email": "a@b.com", "plan": "pro"},
            headers={"X-Admin-Secret": "wrong"},
        ).status_code
        == 401
    )

    issued = client.post(
        "/api/billing/keys",
        json={"email": "a@b.com", "plan": "team"},
        headers={"X-Admin-Secret": "top-secret-admin"},
    )
    assert issued.status_code == 200
    body = issued.json()
    raw_key = body["api_key"]
    assert body["plan"] == "team"
    assert body["daily_limit"] == PLANS["team"].daily_limit

    me = client.get("/api/billing/me", headers={"Authorization": f"Bearer {raw_key}"})
    assert me.status_code == 200
    assert me.json()["plan"] == "team"
    assert me.json()["remaining"] == PLANS["team"].daily_limit
    assert "api_key" not in me.json()

    revoked = client.post(
        "/api/billing/keys/revoke",
        json={"key_prefix": body["key_prefix"]},
        headers={"X-Admin-Secret": "top-secret-admin"},
    )
    assert revoked.status_code == 200
    assert client.get("/api/billing/me", headers={"X-API-Key": raw_key}).status_code == 401


def test_quota_enforced_with_headers_and_429() -> None:
    store = BillingStore(":memory:")
    client = TestClient(create_app(public_mode=True, billing_store=store))

    # Exhaust anonymous free quota on /api/inspect-hook (fast, no network)
    for i in range(PLANS["free"].daily_limit):
        r = client.post(
            "/api/inspect-hook",
            json={"kind": "setup_py", "content": "from setuptools import setup\nsetup(name='ok')"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert r.status_code == 200
        assert r.headers["X-SlopGuard-Plan"] == "free"
        assert r.headers["X-RateLimit-Remaining"] == str(PLANS["free"].daily_limit - i - 1)

    blocked = client.post(
        "/api/inspect-hook",
        json={"kind": "setup_py", "content": "from setuptools import setup\nsetup(name='ok')"},
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0

    # Pro API key bypasses anonymous IP block cleanly.
    pro_key = store.issue_key(email="pro@example.com", plan="pro")["api_key"]
    pro_res = client.post(
        "/api/inspect-hook",
        json={"kind": "setup_py", "content": "from setuptools import setup\nsetup(name='ok')"},
        headers={"X-Forwarded-For": "203.0.113.10", "Authorization": f"Bearer {pro_key}"},
    )
    assert pro_res.status_code == 200
    assert pro_res.headers["X-SlopGuard-Plan"] == "pro"
    assert pro_res.headers["X-RateLimit-Limit"] == str(PLANS["pro"].daily_limit)


def test_razorpay_webhook_signature_and_idempotency(monkeypatch) -> None:
    store = BillingStore(":memory:")
    client = TestClient(create_app(public_mode=True, billing_store=store))

    payload = {
        "event": "payment.captured",
        "payload": {
            "payment": {
                "entity": {
                    "id": "pay_test_001",
                    "email": "dev@india.example",
                    "amount": 79900,
                    "notes": {"plan": "pro"},
                }
            }
        },
    }
    raw = json.dumps(payload).encode("utf-8")

    monkeypatch.delenv("RAZORPAY_WEBHOOK_SECRET", raising=False)
    assert client.post("/api/webhooks/razorpay", content=raw).status_code == 503

    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", "rzp_whsec_test")
    assert (
        client.post(
            "/api/webhooks/razorpay",
            content=raw,
            headers={"X-Razorpay-Signature": "bad"},
        ).status_code
        == 401
    )

    sig = _make_razorpay_sig(raw, "rzp_whsec_test")
    first = client.post("/api/webhooks/razorpay", content=raw, headers={"X-Razorpay-Signature": sig})
    assert first.status_code == 200
    assert first.json()["status"] == "provisioned"
    assert first.json()["plan"] == "pro"
    # Never echo raw API key inside webhook response.
    assert "api_key" not in first.json()

    replay = client.post("/api/webhooks/razorpay", content=raw, headers={"X-Razorpay-Signature": sig})
    assert replay.status_code == 200
    assert replay.json()["status"] == "duplicate"


def test_stripe_webhook_signature_replay_and_idempotency(monkeypatch) -> None:
    store = BillingStore(":memory:")
    client = TestClient(create_app(public_mode=True, billing_store=store))

    payload = {
        "id": "evt_test_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "amount_total": 3900,
                "customer_details": {"email": "team@global.example"},
                "metadata": {"plan": "team"},
            }
        },
    }
    raw = json.dumps(payload).encode("utf-8")

    monkeypatch.delenv("STRIPE_WEBHOOK_SECRET", raising=False)
    assert client.post("/api/webhooks/stripe", content=raw).status_code == 503

    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_test_stripe")
    stale_ts = int(time.time()) - 900
    stale_sig = _make_stripe_sig(raw, "whsec_test_stripe", stale_ts)
    assert (
        client.post("/api/webhooks/stripe", content=raw, headers={"Stripe-Signature": stale_sig}).status_code
        == 400
    )

    now_ts = int(time.time())
    assert (
        client.post(
            "/api/webhooks/stripe",
            content=raw,
            headers={"Stripe-Signature": f"t={now_ts},v1=deadbeef"},
        ).status_code
        == 401
    )

    good_sig = _make_stripe_sig(raw, "whsec_test_stripe", now_ts)
    first = client.post("/api/webhooks/stripe", content=raw, headers={"Stripe-Signature": good_sig})
    assert first.status_code == 200
    assert first.json()["status"] == "provisioned"
    assert first.json()["plan"] == "team"
    assert "api_key" not in first.json()

    replay = client.post("/api/webhooks/stripe", content=raw, headers={"Stripe-Signature": good_sig})
    assert replay.status_code == 200
    assert replay.json()["status"] == "duplicate"
