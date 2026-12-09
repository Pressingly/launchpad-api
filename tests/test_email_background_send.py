"""FOSS-488: the verification mail is sent after the response, not before it."""
import asyncio
import json
import logging

from aiosmtplib.errors import SMTPRecipientRefused, SMTPRecipientsRefused

from src import db, email_sender
from src.main import app
from tests.conftest import new_email, new_sid, submit, submit_payload


class _RecordingSender:
    """Stands in for email_sender.send_verification_email."""

    def __init__(self, error: Exception | None = None):
        self.calls: list[dict] = []
        self._error = error

    async def __call__(self, **kwargs):
        self.calls.append(kwargs)
        if self._error is not None:
            raise self._error


class _BlockedSender(_RecordingSender):
    """Holds every send until released, to observe the response meanwhile."""

    def __init__(self):
        super().__init__()
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def __call__(self, **kwargs):
        self.calls.append(kwargs)
        self.started.set()
        await self.release.wait()


async def _resend(ac, sid):
    return await ac.post(
        "/api/email/resend",
        headers={"X-Auth-Request-Preferred-Username": sid},
    )


def _http_scope(path: str, sid: str) -> dict:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"host", b"test"),
            (b"content-type", b"application/json"),
            (b"x-auth-request-preferred-username", sid.encode()),
        ],
        "client": ("127.0.0.1", 1234),
        "server": ("test", 80),
    }


async def test_submit_response_completes_while_the_send_is_still_running(
    monkeypatch, cleanup_test_users
):
    """Driven at the ASGI level because httpx's ASGITransport waits for the
    whole app call, background task included, before returning."""
    sender = _BlockedSender()
    monkeypatch.setattr(email_sender, "send_verification_email", sender)
    sid = new_sid()
    body = json.dumps(submit_payload(new_email("bg"))).encode()
    sent: list[dict] = []
    response_finished = asyncio.Event()

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body"):
            response_finished.set()

    app_call = asyncio.create_task(app(_http_scope("/api/email", sid), receive, send))
    try:
        await asyncio.wait_for(response_finished.wait(), timeout=5)
        await asyncio.wait_for(sender.started.wait(), timeout=5)

        assert not app_call.done()
        assert sent[0]["status"] == 202
        assert json.loads(sent[1]["body"])["state"] == "pending_verification"
    finally:
        sender.release.set()
        await asyncio.wait_for(app_call, timeout=5)

    assert len(sender.calls) == 1


async def test_submit_sends_exactly_once(monkeypatch, client, cleanup_test_users):
    sender = _RecordingSender()
    monkeypatch.setattr(email_sender, "send_verification_email", sender)
    sid, email = new_sid(), new_email("once")

    resp = await submit(client, sid, email, display_name="Once")

    assert resp.status_code == 202
    assert len(sender.calls) == 1
    assert sender.calls[0]["to_email"] == email
    assert sender.calls[0]["display_name"] == "Once"
    stored = (await db.fetch_user(sid))["verification_token"]
    assert db.hash_token(sender.calls[0]["verification_token"]) == stored


async def test_failed_send_is_logged_without_the_address(
    monkeypatch, client, cleanup_test_users, caplog
):
    sid, email = new_sid(), new_email("refused")
    refused = SMTPRecipientsRefused(
        [SMTPRecipientRefused(550, f"mailbox unavailable {email}", email)]
    )
    monkeypatch.setattr(email_sender, "send_verification_email", _RecordingSender(refused))

    with caplog.at_level(logging.INFO):
        resp = await submit(client, sid, email)

    assert resp.status_code == 202
    failures = [r.getMessage() for r in caplog.records if "email send failed" in r.getMessage()]
    assert failures == [f"verification email send failed for sid={sid}: SMTPRecipientsRefused"]
    assert all(email not in r.getMessage() for r in caplog.records)
    assert (await db.fetch_user(sid))["verified"] is False


async def test_resend_after_a_failed_send_schedules_a_fresh_one(
    monkeypatch, client, cleanup_test_users, valkey_down, caplog
):
    """The failure surfaces as the pending state the portal already shows with
    a resend button; resend must then work and mail a new token."""
    sid, email = new_sid(), new_email("retry")
    monkeypatch.setattr(
        email_sender, "send_verification_email", _RecordingSender(ConnectionError("down"))
    )
    with caplog.at_level(logging.WARNING):
        assert (await submit(client, sid, email)).status_code == 202
    assert f"verification email send failed for sid={sid}: ConnectionError" in caplog.text

    sender = _RecordingSender()
    monkeypatch.setattr(email_sender, "send_verification_email", sender)
    resp = await _resend(client, sid)

    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert len(sender.calls) == 1
    assert sender.calls[0]["to_email"] == email
    stored = (await db.fetch_user(sid))["verification_token"]
    assert db.hash_token(sender.calls[0]["verification_token"]) == stored


async def test_failed_resend_is_logged_and_still_ok(
    monkeypatch, client, cleanup_test_users, valkey_down, caplog
):
    sid, email = new_sid(), new_email("resendfail")
    monkeypatch.setattr(email_sender, "send_verification_email", _RecordingSender())
    await submit(client, sid, email)
    monkeypatch.setattr(
        email_sender, "send_verification_email", _RecordingSender(TimeoutError())
    )

    with caplog.at_level(logging.WARNING):
        resp = await _resend(client, sid)

    assert resp.status_code == 200
    assert f"resend email send failed for sid={sid}: TimeoutError" in caplog.text
    assert email not in caplog.text


async def test_suppressed_collision_schedules_no_send(
    monkeypatch, client, cleanup_test_users
):
    sender = _RecordingSender()
    monkeypatch.setattr(email_sender, "send_verification_email", sender)
    owner, claimant, email = new_sid(), new_sid(), new_email("taken")
    pool = await db.get_pool()
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO foss_users (synthetic_id, real_email, verified, updated_at)"
            " VALUES ($1, $2, TRUE, now())",
            owner, email,
        )

    resp = await submit(client, claimant, email)

    assert resp.status_code == 202
    assert sender.calls == []
