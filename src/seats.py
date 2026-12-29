"""Appbox seats from Askii's Lago: POST /webhooks/lago.

Lago signs every webhook as a JWT (RS256) whose `data` claim is the JSON body,
with the key GET /api/v1/webhooks/json_public_key hands out, and sends one
X-Lago-Unique-Key per webhook that its retries repeat. Lago retries a webhook
that does not get a 2xx (3 attempts by default), so:

- 2xx for everything verified and understood, including the events and plans a
  seat does not care about, so Lago does not retry them;
- 401 when the signature does not hold, 400 when a seat webhook is unusable;
- 503 when the database cannot take it, so Lago tries again.

A seat is keyed by the Lago subscription and belongs to the customer's
external_id: the Cognito `sub` on Askii's Lago, not the cognito:username that the
rest of launchpad-api calls the mPass ID.
"""
import base64
import binascii
import json
import logging
from datetime import datetime
from functools import lru_cache
from typing import Optional

import asyncpg
import jwt
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictStr, ValidationError, field_validator

from src import db
from src.config import settings

logger = logging.getLogger(__name__)
router = APIRouter()

SEAT_WEBHOOK_TYPES = ("subscription.started", "subscription.terminated")


class LagoSubscription(BaseModel):
    """The parts of Lago's subscription payload a seat needs; the rest is ignored."""

    model_config = ConfigDict(extra="ignore")

    lago_id: StrictStr
    external_customer_id: StrictStr
    plan_code: StrictStr
    started_at: Optional[datetime] = None
    terminated_at: Optional[datetime] = None

    @field_validator("lago_id", "external_customer_id", "plan_code")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


@lru_cache(maxsize=4)
def _public_key(configured: str) -> str:
    """The PEM, from either the PEM itself or the base64 form Lago hands out."""
    configured = configured.strip()
    if configured.startswith("-----BEGIN"):
        return configured
    try:
        return base64.b64decode(configured, validate=True).decode()
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise RuntimeError("LAGO_WEBHOOK_PUBLIC_KEY is neither a PEM nor base64 of one") from exc


def require_settings() -> None:
    """Refuse to start with a key that cannot be read, rather than 500 on every
    webhook. No-op while the route is off."""
    if settings.lago_webhook_public_key:
        try:
            load_pem_public_key(_public_key(settings.lago_webhook_public_key).encode())
        except ValueError as exc:
            raise RuntimeError("LAGO_WEBHOOK_PUBLIC_KEY is not a readable public key") from exc


def _verified_payload(request: Request, body: bytes) -> dict:
    """The webhook's payload once its signature holds; 401 otherwise."""
    if request.headers.get("x-lago-signature-algorithm") != "jwt":
        raise _refused("signature algorithm is not jwt")
    signature = request.headers.get("x-lago-signature", "")
    if not signature:
        raise _refused("no signature")
    options = {"require": ["data", "iss"]}
    try:
        claims = jwt.decode(
            signature,
            _public_key(settings.lago_webhook_public_key),
            algorithms=["RS256"],
            issuer=settings.lago_webhook_issuer or None,
            options=options,
        )
    except jwt.InvalidTokenError as exc:
        raise _refused("signature does not hold (%s)", type(exc).__name__)
    try:
        signed = json.loads(claims["data"])
        sent = json.loads(body)
    except (TypeError, ValueError):
        raise _refused("signed data or body is not JSON")
    # What is acted on is what was signed; a body that differs is not Lago's.
    if signed != sent or not isinstance(signed, dict):
        raise _refused("body is not the signed data")
    return signed


def _refused(reason: str, *args) -> HTTPException:
    logger.warning("lago webhook: refused, " + reason, *args)
    return HTTPException(status_code=401, detail="invalid_signature")


@router.post("/webhooks/lago")
async def lago_webhook(request: Request):
    if not settings.lago_webhook_public_key:
        raise HTTPException(status_code=404, detail="Not Found")

    payload = _verified_payload(request, await request.body())

    webhook_type = payload.get("webhook_type")
    if webhook_type not in SEAT_WEBHOOK_TYPES:
        return {"result": "ignored"}

    unique_key = request.headers.get("x-lago-unique-key", "").strip()
    if not unique_key:
        raise HTTPException(status_code=400, detail="missing_unique_key")
    try:
        subscription = LagoSubscription.model_validate(payload.get("subscription"))
    except ValidationError as exc:
        logger.warning("lago webhook: %s %s has an unusable subscription: %s",
                       webhook_type, unique_key, exc.errors(include_input=False))
        raise HTTPException(status_code=400, detail="invalid_subscription")

    if not subscription.plan_code.startswith(settings.seat_plan_code_prefix):
        return {"result": "ignored"}

    try:
        applied = await record(unique_key, webhook_type, subscription)
    except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError) as exc:
        logger.error("lago webhook: %s %s not recorded: %s: %s",
                     webhook_type, unique_key, type(exc).__name__, exc)
        raise HTTPException(status_code=503, detail="unavailable")

    logger.info("lago webhook: %s %s for subscription %s %s",
                webhook_type, unique_key, subscription.lago_id,
                "applied" if applied else "already applied")
    return {"result": "applied" if applied else "duplicate"}


async def record(unique_key: str, webhook_type: str, subscription: LagoSubscription) -> bool:
    """Apply one seat webhook. False when this unique key was applied before.

    The event row and the seat change commit together, so a failure leaves
    neither and Lago's retry applies both."""
    pool = await db.get_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            first = await conn.fetchval(
                """
                INSERT INTO lago_webhook_events (unique_key, webhook_type, lago_subscription_id)
                VALUES ($1, $2, $3)
                ON CONFLICT (unique_key) DO NOTHING
                RETURNING unique_key
                """,
                unique_key, webhook_type, subscription.lago_id,
            )
            if first is None:
                return False
            if webhook_type == "subscription.started":
                await _start(conn, subscription)
            else:
                await _terminate(conn, subscription)
    return True


async def _start(conn: asyncpg.Connection, s: LagoSubscription) -> None:
    # A terminated row stays terminated, and cognito_sub never changes.
    await conn.execute(
        """
        INSERT INTO seats (lago_subscription_id, cognito_sub, plan_code, status, started_at)
        VALUES ($1, $2, $3, 'active', $4)
        ON CONFLICT (lago_subscription_id) DO UPDATE
           SET plan_code = EXCLUDED.plan_code,
               started_at = COALESCE(seats.started_at, EXCLUDED.started_at),
               updated_at = now()
         WHERE seats.status = 'active'
        """,
        s.lago_id, s.external_customer_id, s.plan_code, s.started_at,
    )


async def _terminate(conn: asyncpg.Connection, s: LagoSubscription) -> None:
    await conn.execute(
        """
        INSERT INTO seats (lago_subscription_id, cognito_sub, plan_code, status, started_at, ends_at)
        VALUES ($1, $2, $3, 'terminated', $4, COALESCE($5, now()))
        ON CONFLICT (lago_subscription_id) DO UPDATE
           SET status = 'terminated',
               ends_at = EXCLUDED.ends_at,
               updated_at = now()
         WHERE seats.status = 'active'
        """,
        s.lago_id, s.external_customer_id, s.plan_code, s.started_at, s.terminated_at,
    )


# -----------------------------------------------------------------------------
# GET /api/seat: the read side, for the portal.
# -----------------------------------------------------------------------------
def _links() -> dict[str, str]:
    links = {}
    if settings.appbox_get_url:
        links["get_appbox"] = settings.appbox_get_url
    if settings.appbox_manage_url:
        links["manage"] = settings.appbox_manage_url
    return links


@router.get("/api/seat")
async def get_seat(x_auth_request_user: str = Header(default="")):
    """The signed-in person's seat. Keyed by the Cognito `sub`, which oauth2-proxy
    forwards as X-Auth-Request-User -- not /api/me's mPass id. Only the edge
    header is trusted; a query string or cookie is not identity."""
    if not settings.lago_webhook_public_key:
        raise HTTPException(status_code=404, detail="Not Found")
    sub = x_auth_request_user.strip()
    if not sub:
        raise HTTPException(status_code=400, detail="missing_identity")

    try:
        seat = await _current_seat(sub)
    except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError) as exc:
        logger.error("seat read failed: %s: %s", type(exc).__name__, exc)
        raise HTTPException(status_code=503, detail="unavailable")

    body = {"status": "none", "since": None, "ends_at": None, "plan_code": None, "links": _links()}
    if seat is not None:
        body["status"] = "active" if seat["status"] == "active" else "ended"
        body["since"] = seat["started_at"].isoformat() if seat["started_at"] else None
        body["ends_at"] = seat["ends_at"].isoformat() if seat["ends_at"] else None
        body["plan_code"] = seat["plan_code"]
    # Seat state changes out of band (a Lago webhook), so a cached copy could show
    # a seat that has since ended; never store it.
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


async def has_active_seat(sub: str) -> bool:
    """True when `sub` holds at least one active seat. For the edge gate
    (/api/authz). Reuses the read side: `_current_seat` orders an active row
    first, so a non-active row back means there is no active seat."""
    seat = await _current_seat(sub)
    return seat is not None and seat["status"] == "active"


async def _current_seat(sub: str) -> Optional[asyncpg.Record]:
    """The seat that decides the person's status: an active one if any, else the
    most recently ended. A person holds a seat while any of their rows is active."""
    pool = await db.get_pool()
    async with pool.acquire() as conn:
        return await conn.fetchrow(
            """
            SELECT status, plan_code, started_at, ends_at
            FROM seats
            WHERE cognito_sub = $1
            ORDER BY (status = 'active') DESC,
                     COALESCE(ends_at, started_at, created_at) DESC
            LIMIT 1
            """,
            sub,
        )
