"""Shared mode (LAUNCHPAD_SHARED_MODE): one launchpad-api for every SMB.

Three things exist only here: the lock that keeps a person out of another SMB's
apps, the portal's question which SMB and apps the signed-in person has, and the
answer the sign-in broker asks for at each sign-in and refresh
(contract: tests/contracts/launchpad-signin-identity.openapi.yaml).
"""
import hmac
import logging
import re
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictStr, ValidationError

from src import db, smbs
from src.config import settings

logger = logging.getLogger(__name__)
router = APIRouter()

MIN_BROKER_TOKEN_LENGTH = 32

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def require_settings() -> None:
    """Refuse to start half-configured. No-op when shared mode is off."""
    if not settings.launchpad_shared_mode:
        return
    if len(settings.launchpad_broker_token) < MIN_BROKER_TOKEN_LENGTH:
        raise RuntimeError(
            "LAUNCHPAD_SHARED_MODE needs LAUNCHPAD_BROKER_TOKEN, at least "
            f"{MIN_BROKER_TOKEN_LENGTH} characters."
        )
    if not settings.synthetic_email_domain:
        raise RuntimeError("LAUNCHPAD_SHARED_MODE needs SYNTHETIC_EMAIL_DOMAIN.")


def smb_key_from_host(host: str) -> Optional[str]:
    """`<app>.<smb>.<PLATFORM_DOMAIN>` -> `<smb>`; None for any other shape."""
    base = re.escape(settings.platform_domain.lower())
    match = re.fullmatch(rf"{_LABEL}\.({_LABEL})\.{base}(?::[0-9]{{1,5}})?", host.lower())
    return match.group(1) if match else None


def _session_corporate_id(request: Request) -> Optional[str]:
    """The signed-in person's corporate ID as oauth2-proxy reports it; None unless
    there is exactly one. oauth2-proxy joins several groups with commas."""
    groups = request.headers.getlist("x-auth-request-groups")
    if len(groups) != 1 or not groups[0] or "," in groups[0]:
        return None
    return groups[0]


def _denied(reason: str, *args) -> JSONResponse:
    # One answer for every reason: which SMBs exist, or are paused, is not the
    # caller's business. The log line has the reason.
    logger.warning("authz: refused, " + reason, *args)
    return JSONResponse(
        status_code=403,
        content={
            "error": "smb_access_denied",
            "detail": "Your organization does not have access to this app.",
        },
    )


def _list_unavailable(exc: Exception) -> JSONResponse:
    logger.error("authz: SMB lookup failed: %s", type(exc).__name__)
    return JSONResponse(
        status_code=503,
        content={
            "error": "verification_service_unavailable",
            "detail": "The organization list is temporarily unavailable.",
        },
    )


async def smb_refusal(request: Request) -> Optional[JSONResponse]:
    """The lock. None only when the caller's corporate ID is exactly that of the
    active SMB that owns the requested host; otherwise the response to send."""
    forwarded_for = request.headers.getlist("x-forwarded-for")
    if len(forwarded_for) != 1 or "," in forwarded_for[0]:
        # Traefik sends this ForwardAuth exactly one address when it ignores the
        # client's X-Forwarded-* headers, and the whole chain when it trusts
        # them. In the second case X-Forwarded-Host may be the client's own
        # text, so nothing below would mean anything.
        logger.error(
            "authz: X-Forwarded-For is not a single address; the verify-gate "
            "middleware must set trustForwardHeader: false in shared mode"
        )
        return JSONResponse(
            status_code=503,
            content={
                "error": "gate_misconfigured",
                "detail": "The gate cannot trust the forwarded host.",
            },
        )

    hosts = request.headers.getlist("x-forwarded-host")
    key = smb_key_from_host(hosts[0]) if len(hosts) == 1 else None
    if key is None:
        return _denied("no single app host in X-Forwarded-Host: %r", hosts)

    corporate_id = _session_corporate_id(request)
    if corporate_id is None:
        return _denied("host smb=%s, not exactly one corporate ID in the session", key)

    try:
        smb = await smbs.directory.by_key(key)
    except Exception as exc:
        return _list_unavailable(exc)
    if smb is None:
        return _denied("host smb=%s is not listed", key)
    if not smb.active:
        return _denied("host smb=%s is paused", key)
    if corporate_id != smb.corporate_id:
        return _denied("host smb=%s, session is for corporate ID %r", key, corporate_id)
    return None


@router.get("/api/smb")
async def my_smb(request: Request):
    """The SMB of the signed-in person and the apps it has, for the portal page.

    Only the session's corporate ID decides. Nothing the browser sends is read, so
    there is no way to ask for another SMB."""
    if not settings.launchpad_shared_mode:
        raise HTTPException(status_code=404)
    corporate_id = _session_corporate_id(request)
    if corporate_id is None:
        return _denied("portal, not exactly one corporate ID in the session")
    try:
        smb = await smbs.directory.by_corporate_id(corporate_id)
    except Exception as exc:
        return _list_unavailable(exc)
    if smb is None or not smb.active:
        return _denied("portal, no active SMB has corporate ID %r", corporate_id)
    domain = f"{smb.key}.{settings.platform_domain}"
    return JSONResponse(
        {
            "name": smb.name,
            "apps": {
                app: f"{settings.platform_protocol}://{label}.{domain}"
                for app, label in smb.apps.items()
            },
        },
        headers={"Cache-Control": "no-store"},
    )


class IdentityQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mpass_id: StrictStr
    corporate_id: StrictStr


def _is_broker(request: Request) -> bool:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    expected = settings.launchpad_broker_token
    return (
        bool(expected)
        and scheme.lower() == "bearer"
        and hmac.compare_digest(token.strip().encode(), expected.encode())
    )


@router.post("/internal/signin/identity")
async def signin_identity(request: Request):
    # The body is read by hand so that a caller without the token learns nothing
    # from it, and so that the route does not exist when shared mode is off.
    if not settings.launchpad_shared_mode:
        raise HTTPException(status_code=404)
    if not _is_broker(request):
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    try:
        query = IdentityQuery.model_validate_json(await request.body())
    except ValidationError:
        raise HTTPException(status_code=422, detail="body is not an IdentityQuery")

    try:
        smb = await smbs.directory.by_corporate_id(query.corporate_id)
        if smb is None or not smb.active:
            return JSONResponse(status_code=404, content={"error": "unknown_corporate"})
        email = await db.fetch_verified_email(query.mpass_id)
    except Exception as exc:
        # Never email_verified false: the broker would sign a verified person in
        # under their synthetic address and every app would open a second account.
        logger.error("signin identity: lookup failed: %s", type(exc).__name__)
        return JSONResponse(status_code=503, content={"error": "lookup_failed"})

    return {
        "mpass_id": query.mpass_id,
        "corporate_id": query.corporate_id,
        "email_verified": email is not None,
        "email": email,
    }
