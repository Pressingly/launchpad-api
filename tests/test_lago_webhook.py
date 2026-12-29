"""POST /webhooks/lago: Askii's Lago tells launchpad-api who holds an Appbox seat.

Lago signs each webhook as a JWT (RS256) whose `data` claim is the JSON body, and
sends one X-Lago-Unique-Key per webhook that its retries repeat. A seat is keyed
by the Lago subscription and belongs to the customer's external_id, which on
Askii's Lago is the Cognito `sub`.
"""
import base64
import json
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.config import settings

ISSUER = "https://lago.test.example.com"


def _keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return private, public_pem


LAGO_KEY, LAGO_PUBLIC_PEM = _keypair()
OTHER_KEY, _ = _keypair()


@pytest.fixture
async def lago(monkeypatch, admin_conn):
    monkeypatch.setattr(settings, "lago_webhook_public_key", LAGO_PUBLIC_PEM)
    monkeypatch.setattr(settings, "lago_webhook_issuer", "")
    monkeypatch.setattr(settings, "seat_plan_code_prefix", "appbox_")
    yield admin_conn
    await admin_conn.execute("DELETE FROM seats WHERE lago_subscription_id LIKE 'test_%'")
    await admin_conn.execute("DELETE FROM lago_webhook_events WHERE unique_key LIKE 'test_%'")


def _subscription(sub_id=None, customer=None, plan_code="appbox_monthly_4_usd", **extra):
    return {
        "lago_id": sub_id or f"test_{uuid.uuid4()}",
        "external_id": "ext-sub-1",
        "external_customer_id": customer or str(uuid.uuid4()),
        "plan_code": plan_code,
        "status": "active",
        "started_at": "2026-12-28T03:00:00Z",
        "terminated_at": None,
        **extra,
    }


def _payload(webhook_type, subscription):
    return {"webhook_type": webhook_type, "object_type": "subscription", "subscription": subscription}


async def _send(client, payload, *, key=LAGO_KEY, unique_key=None, issuer=ISSUER, body=None,
                algorithm="jwt", signature=None):
    data = json.dumps(payload)
    if signature is None:
        signature = jwt.encode({"data": data, "iss": issuer}, key, algorithm="RS256")
    headers = {
        "Content-Type": "application/json",
        "X-Lago-Signature": signature,
        "X-Lago-Signature-Algorithm": algorithm,
    }
    if unique_key is not False:
        headers["X-Lago-Unique-Key"] = unique_key or f"test_{uuid.uuid4()}"
    return await client.post("/webhooks/lago", content=body if body is not None else data, headers=headers)


async def _seat(conn, sub_id):
    return await conn.fetchrow("SELECT * FROM seats WHERE lago_subscription_id = $1", sub_id)


async def test_the_route_does_not_exist_until_a_lago_key_is_configured(client, monkeypatch):
    monkeypatch.setattr(settings, "lago_webhook_public_key", "")
    response = await _send(client, _payload("subscription.started", _subscription()))
    assert response.status_code == 404


async def test_a_started_appbox_subscription_gives_its_customer_a_seat(client, lago):
    sub = _subscription()
    response = await _send(client, _payload("subscription.started", sub))

    assert response.status_code == 200
    assert response.json() == {"result": "applied"}
    seat = await _seat(lago, sub["lago_id"])
    assert seat["cognito_sub"] == sub["external_customer_id"]
    assert seat["plan_code"] == "appbox_monthly_4_usd"
    assert seat["status"] == "active"
    assert seat["started_at"] is not None
    assert seat["ends_at"] is None


async def test_a_retry_of_the_same_webhook_is_acknowledged_and_applied_once(client, lago):
    sub = _subscription()
    key = f"test_{uuid.uuid4()}"
    first = await _send(client, _payload("subscription.started", sub), unique_key=key)
    again = await _send(client, _payload("subscription.started", sub), unique_key=key)

    assert first.json() == {"result": "applied"}
    assert again.status_code == 200
    assert again.json() == {"result": "duplicate"}
    assert await lago.fetchval("SELECT count(*) FROM lago_webhook_events WHERE unique_key = $1", key) == 1


async def test_a_terminated_subscription_ends_the_seat(client, lago):
    sub = _subscription()
    await _send(client, _payload("subscription.started", sub))
    ended = dict(sub, status="terminated", terminated_at="2026-12-29T03:00:00Z")
    response = await _send(client, _payload("subscription.terminated", ended))

    assert response.json() == {"result": "applied"}
    seat = await _seat(lago, sub["lago_id"])
    assert seat["status"] == "terminated"
    assert seat["ends_at"].isoformat() == "2026-12-29T03:00:00+00:00"


async def test_a_termination_that_arrives_first_still_records_an_ended_seat(client, lago):
    sub = _subscription(status="terminated", terminated_at="2026-12-29T03:00:00Z")
    await _send(client, _payload("subscription.terminated", sub))

    seat = await _seat(lago, sub["lago_id"])
    assert seat["status"] == "terminated"


async def test_an_ended_seat_is_never_reopened_by_a_late_or_replayed_start(client, lago):
    """The unique key is a header, outside the signature, so a captured start can
    be replayed under a new key. Termination is final for that reason."""
    sub = _subscription()
    await _send(client, _payload("subscription.started", sub))
    await _send(client, _payload("subscription.terminated", dict(sub, terminated_at="2026-12-29T03:00:00Z")))
    await _send(client, _payload("subscription.started", sub))

    assert (await _seat(lago, sub["lago_id"]))["status"] == "terminated"


async def test_a_seat_never_moves_to_another_customer(client, lago):
    sub = _subscription()
    await _send(client, _payload("subscription.started", sub))
    await _send(client, _payload("subscription.started", dict(sub, external_customer_id=str(uuid.uuid4()))))

    assert (await _seat(lago, sub["lago_id"]))["cognito_sub"] == sub["external_customer_id"]


@pytest.mark.parametrize("plan_code", ["askii_monthly", "dv4163_monthly", "xappbox_monthly"])
async def test_other_plans_are_acknowledged_and_ignored(client, lago, plan_code):
    sub = _subscription(plan_code=plan_code)
    response = await _send(client, _payload("subscription.started", sub))

    assert response.status_code == 200
    assert response.json() == {"result": "ignored"}
    assert await _seat(lago, sub["lago_id"]) is None


@pytest.mark.parametrize("webhook_type", ["subscription.updated", "invoice.created", "customer.created"])
async def test_other_webhook_types_are_acknowledged_and_ignored(client, lago, webhook_type):
    sub = _subscription()
    response = await _send(client, _payload(webhook_type, sub))

    assert response.status_code == 200
    assert response.json() == {"result": "ignored"}
    assert await _seat(lago, sub["lago_id"]) is None


async def test_a_webhook_signed_by_another_key_is_refused(client, lago):
    sub = _subscription()
    response = await _send(client, _payload("subscription.started", sub), key=OTHER_KEY)

    assert response.status_code == 401
    assert await _seat(lago, sub["lago_id"]) is None


async def test_a_token_whose_inner_algorithm_is_swapped_is_refused(client, lago):
    """Algorithm confusion: verification pins RS256, so a token whose header
    claims HS256 (the public key abused as an HMAC secret) or alg=none must not
    pass -- PyJWT rejects the header alg before the key is ever used. Tokens are
    hand-assembled because PyJWT itself refuses to HMAC-sign with an RSA key."""
    import hashlib
    import hmac

    sub = _subscription()
    payload = _payload("subscription.started", sub)

    def _seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    claims = _seg({"data": json.dumps(payload), "iss": ISSUER})

    hs_input = _seg({"alg": "HS256", "typ": "JWT"}) + "." + claims
    hs_sig = base64.urlsafe_b64encode(
        hmac.new(LAGO_PUBLIC_PEM.encode(), hs_input.encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    assert (await _send(client, payload, signature=hs_input + "." + hs_sig)).status_code == 401

    unsigned = _seg({"alg": "none", "typ": "JWT"}) + "." + claims + "."
    assert (await _send(client, payload, signature=unsigned)).status_code == 401

    assert await _seat(lago, sub["lago_id"]) is None


@pytest.mark.parametrize("signature,algorithm", [("", "jwt"), ("not-a-jwt", "jwt"), (None, "hmac")])
async def test_a_missing_malformed_or_non_jwt_signature_is_refused(client, lago, signature, algorithm):
    sub = _subscription()
    response = await _send(
        client, _payload("subscription.started", sub), signature=signature, algorithm=algorithm
    )

    assert response.status_code == 401
    assert await _seat(lago, sub["lago_id"]) is None


async def test_a_body_that_is_not_what_was_signed_is_refused(client, lago):
    signed = _subscription()
    sent = dict(signed, external_customer_id=str(uuid.uuid4()))
    response = await _send(
        client, _payload("subscription.started", signed),
        body=json.dumps(_payload("subscription.started", sent)),
    )

    assert response.status_code == 401
    assert await _seat(lago, signed["lago_id"]) is None


async def test_the_issuer_is_checked_when_one_is_configured(client, lago, monkeypatch):
    monkeypatch.setattr(settings, "lago_webhook_issuer", ISSUER)
    sub = _subscription()

    wrong = await _send(client, _payload("subscription.started", sub), issuer="https://another-lago.example.com")
    right = await _send(client, _payload("subscription.started", sub))

    assert wrong.status_code == 401
    assert right.status_code == 200


async def test_the_key_is_accepted_in_the_base64_form_lago_hands_out(client, lago, monkeypatch):
    """GET /api/v1/webhooks/json_public_key returns the PEM base64-encoded."""
    monkeypatch.setattr(settings, "lago_webhook_public_key", base64.b64encode(LAGO_PUBLIC_PEM.encode()).decode())
    response = await _send(client, _payload("subscription.started", _subscription()))
    assert response.status_code == 200


async def test_a_webhook_without_a_unique_key_is_refused(client, lago):
    response = await _send(client, _payload("subscription.started", _subscription()), unique_key=False)
    assert response.status_code == 400


@pytest.mark.parametrize("missing", ["lago_id", "external_customer_id", "plan_code"])
async def test_a_subscription_missing_what_a_seat_needs_is_refused(client, lago, missing):
    sub = _subscription()
    sub.pop(missing)
    response = await _send(client, _payload("subscription.started", sub))
    assert response.status_code == 400


async def test_the_service_role_cannot_delete_seats(lago):
    import asyncpg

    from src import db

    pool = await db.get_pool()
    async with pool.acquire() as conn:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await conn.execute("DELETE FROM seats WHERE lago_subscription_id = 'test_none'")
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await conn.execute("DELETE FROM lago_webhook_events WHERE unique_key = 'test_none'")


def test_startup_refuses_a_key_it_cannot_read(monkeypatch):
    from src import seats

    monkeypatch.setattr(settings, "lago_webhook_public_key", "not a key")
    with pytest.raises(RuntimeError):
        seats.require_settings()


@pytest.mark.parametrize("key", ["", LAGO_PUBLIC_PEM])
def test_startup_accepts_no_key_or_a_readable_one(monkeypatch, key):
    from src import seats

    monkeypatch.setattr(settings, "lago_webhook_public_key", key)
    seats.require_settings()
