"""Verification email sender — talks to SMTP (Workspace in prod, Mailpit in dev)."""
import asyncio
import logging
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

import aiosmtplib
from aiosmtplib.errors import SMTPConnectError, SMTPResponseException
from jinja2 import Environment, FileSystemLoader, select_autoescape

from src.config import settings


logger = logging.getLogger(__name__)
TEMPLATE_DIR = Path(__file__).parent.parent / "templates"

# Only a failure to open the session is retried. It happens before any message
# data reaches the relay, so a retry cannot deliver the mail twice. A timeout or
# disconnect later in the session may land after the relay accepted DATA, so
# those are final. SMTPConnectTimeoutError is a subclass.
_RETRYABLE_SMTP_ERRORS = (SMTPConnectError,)

_MAX_ATTEMPTS = 3
_INITIAL_BACKOFF_SECONDS = 1.0


# Autoescape HTML templates so user-provided values (e.g. display_name) can't inject
# markup into the HTML email; the plain-text .txt template is left literal.
_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html"]),
)


def _render(template_name: str, **kwargs) -> str:
    return _jinja_env.get_template(template_name).render(**kwargs)


def describe_smtp_error(exc: BaseException) -> str:
    """Exception class and SMTP reply code, never the message.

    SMTP error text routinely echoes the recipient address (a refused RCPT, an
    SES "identity not verified" reply), so it must not reach the logs.
    """
    if isinstance(exc, SMTPResponseException):
        return f"{type(exc).__name__} (code {exc.code})"
    return type(exc).__name__


async def _send_with_retry(msg: EmailMessage, smtp_kwargs: dict) -> None:
    """Send via aiosmtplib, retrying only connection failures.

    Up to _MAX_ATTEMPTS attempts with exponential backoff. Any other error is
    raised at once, see _RETRYABLE_SMTP_ERRORS.
    """
    for attempt in range(1, _MAX_ATTEMPTS + 1):
        try:
            await aiosmtplib.send(msg, **smtp_kwargs)
        except _RETRYABLE_SMTP_ERRORS as exc:
            if attempt == _MAX_ATTEMPTS:
                logger.error(
                    "SMTP send failed after %d attempts: %s",
                    _MAX_ATTEMPTS, describe_smtp_error(exc),
                )
                raise
            wait = _INITIAL_BACKOFF_SECONDS * (2 ** (attempt - 1))
            logger.warning(
                "SMTP send attempt %d/%d failed: %s; retrying in %.1fs",
                attempt, _MAX_ATTEMPTS, describe_smtp_error(exc), wait,
            )
            await asyncio.sleep(wait)
            continue
        if attempt > 1:
            logger.info("SMTP send succeeded on attempt %d/%d", attempt, _MAX_ATTEMPTS)
        return


async def send_verification_email(
    to_email: str,
    display_name: Optional[str],
    verification_token: str,
) -> None:
    """Send a verification email to to_email via configured SMTP.
    Retries connection failures up to 3 times with exponential backoff."""
    verification_url = f"{settings.verification_url_base}?token={verification_token}"

    text_body = _render(
        "verify_email.txt",
        display_name=display_name,
        verification_url=verification_url,
        expiry_hours=settings.verification_link_expiry_hours,
    )
    html_body = _render(
        "verify_email.html",
        display_name=display_name,
        verification_url=verification_url,
        expiry_hours=settings.verification_link_expiry_hours,
    )

    msg = EmailMessage()
    msg["From"] = f"{settings.from_name} <{settings.from_address}>"
    msg["To"] = to_email
    msg["Subject"] = "Verify your email — FOSS Launchpad"
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    smtp_kwargs = dict(
        hostname=settings.smtp_host,
        port=settings.smtp_port,
        use_tls=False,
        start_tls=settings.smtp_use_tls,
        timeout=settings.smtp_timeout_seconds,
    )
    if settings.smtp_user:
        smtp_kwargs["username"] = settings.smtp_user
        smtp_kwargs["password"] = settings.smtp_password

    await _send_with_retry(msg, smtp_kwargs)
