"""Tests for email_sender module."""
import pytest
import httpx

from src.email_sender import send_verification_email


@pytest.mark.asyncio
async def test_send_verification_email_via_mailpit():
    # Clear Mailpit inbox
    async with httpx.AsyncClient() as ac:
        await ac.delete("http://mailpit:8025/api/v1/messages")

    await send_verification_email(
        to_email="testrecipient@example.com",
        display_name="Test Recipient",
        verification_token="testtoken123",
    )

    async with httpx.AsyncClient() as ac:
        resp = await ac.get("http://mailpit:8025/api/v1/messages")
        data = resp.json()

    assert data["total"] == 1
    message = data["messages"][0]
    assert "testrecipient@example.com" in str(message["To"])
    assert "Verify your email" in message["Subject"]


async def test_send_retries_transient_failure_then_succeeds(monkeypatch, caplog):
    """Connection failure on first 2 attempts, success on third."""
    from src import email_sender
    from aiosmtplib.errors import SMTPConnectError

    call_count = {"n": 0}

    async def flaky_send(msg, **kwargs):
        call_count["n"] += 1
        if call_count["n"] < 3:
            raise SMTPConnectError("transient network blip")
        return None  # success

    # Skip real sleep to keep the test fast
    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(email_sender.aiosmtplib, "send", flaky_send)
    monkeypatch.setattr(email_sender.asyncio, "sleep", no_sleep)

    with caplog.at_level("WARNING"):
        await email_sender.send_verification_email(
            to_email="recipient@example.com",
            display_name=None,
            verification_token="testtoken123",
        )

    assert call_count["n"] == 3
    # Two warnings logged (failed attempt 1 and attempt 2; attempt 3 was success)
    warning_msgs = [r.message for r in caplog.records if r.levelname == "WARNING"]
    assert sum("SMTP send attempt" in m for m in warning_msgs) == 2


async def test_send_does_not_retry_permanent_auth_failure(monkeypatch, caplog):
    """SMTPAuthenticationError raises immediately, no retry."""
    from src import email_sender
    from aiosmtplib.errors import SMTPAuthenticationError

    call_count = {"n": 0}

    async def auth_fail_send(msg, **kwargs):
        call_count["n"] += 1
        raise SMTPAuthenticationError(535, "auth denied")

    monkeypatch.setattr(email_sender.aiosmtplib, "send", auth_fail_send)

    with pytest.raises(SMTPAuthenticationError):
        await email_sender.send_verification_email(
            to_email="recipient@example.com",
            display_name=None,
            verification_token="testtoken123",
        )

    assert call_count["n"] == 1  # No retry


@pytest.mark.parametrize(
    "error",
    [
        "SMTPReadTimeoutError",
        "SMTPServerDisconnected",
        "SMTPDataError",
    ],
)
async def test_send_does_not_retry_after_the_session_opened(monkeypatch, error):
    """A failure after connect may follow the relay accepting DATA, so a retry
    could deliver the mail twice. Exactly one attempt, then raise."""
    from src import email_sender
    from aiosmtplib import errors

    exc_class = getattr(errors, error)
    exc = exc_class(451, "late failure") if error == "SMTPDataError" else exc_class("late failure")
    call_count = {"n": 0}

    async def failing_send(msg, **kwargs):
        call_count["n"] += 1
        raise exc

    monkeypatch.setattr(email_sender.aiosmtplib, "send", failing_send)

    with pytest.raises(exc_class):
        await email_sender.send_verification_email(
            to_email="recipient@example.com",
            display_name=None,
            verification_token="testtoken123",
        )

    assert call_count["n"] == 1


async def test_send_retries_connect_timeout_and_gives_up(monkeypatch, caplog):
    from src import email_sender
    from aiosmtplib.errors import SMTPConnectTimeoutError

    call_count = {"n": 0}

    async def timing_out_send(msg, **kwargs):
        call_count["n"] += 1
        raise SMTPConnectTimeoutError("connect timed out")

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr(email_sender.aiosmtplib, "send", timing_out_send)
    monkeypatch.setattr(email_sender.asyncio, "sleep", no_sleep)

    with caplog.at_level("WARNING"), pytest.raises(SMTPConnectTimeoutError):
        await email_sender.send_verification_email(
            to_email="recipient@example.com",
            display_name=None,
            verification_token="testtoken123",
        )

    assert call_count["n"] == email_sender._MAX_ATTEMPTS
    assert any("SMTP send failed after" in r.getMessage() for r in caplog.records)


async def test_send_passes_the_configured_timeout(monkeypatch):
    from src import email_sender

    seen = {}

    async def capturing_send(msg, **kwargs):
        seen.update(kwargs)

    monkeypatch.setattr(email_sender.aiosmtplib, "send", capturing_send)
    monkeypatch.setattr(email_sender.settings, "smtp_timeout_seconds", 7.5)

    await email_sender.send_verification_email(
        to_email="recipient@example.com",
        display_name=None,
        verification_token="testtoken123",
    )

    assert seen["timeout"] == 7.5


def test_describe_smtp_error_omits_the_message():
    from src import email_sender
    from aiosmtplib.errors import (
        SMTPRecipientRefused,
        SMTPRecipientsRefused,
        SMTPResponseException,
    )

    address = "secret-person@example.com"
    refused = SMTPRecipientsRefused([SMTPRecipientRefused(550, f"no such user {address}", address)])
    rejected = SMTPResponseException(554, f"identity not verified: {address}")

    assert address not in email_sender.describe_smtp_error(refused)
    assert email_sender.describe_smtp_error(rejected) == "SMTPResponseException (code 554)"


@pytest.mark.parametrize("value", ["0", "-1"])
def test_smtp_timeout_must_be_positive(monkeypatch, value):
    from pydantic import ValidationError
    from src.config import Settings

    monkeypatch.setenv("SMTP_TIMEOUT_SECONDS", value)
    with pytest.raises(ValidationError):
        Settings()
