"""Nobody may verify <someone else's mPass id>@SYNTHETIC_EMAIL_DOMAIN: apps match
accounts on the email, so it would sign them in as that person. In both modes."""
import pytest

from src import db, email_sender
from src.config import settings
from tests.conftest import (
    audit_actions, new_email, new_sid, relink_state, seed_pending, seed_relinked,
    submit,
)
from tests.shared_mode import PORTAL, shared_mode  # noqa: F401 (fixture)


def _synthetic(sid: str) -> str:
    return f"{sid}@{settings.synthetic_email_domain}"


@pytest.fixture
def sent(monkeypatch):
    messages = []

    async def record(**kwargs):
        messages.append(kwargs["to_email"])

    monkeypatch.setattr(email_sender, "send_verification_email", record)
    return messages


@pytest.mark.parametrize("change_case", [str, str.upper])
async def test_submitting_it_sends_no_mail_and_does_not_say_why(
    client, cleanup_test_users, sent, change_case
):
    victim, attacker = new_sid(), new_sid()
    await seed_pending(victim, new_email(), f"tok-{victim}")

    response = await submit(client, attacker, change_case(_synthetic(victim)))

    assert response.status_code == 202
    assert response.json()["state"] == "pending_verification"
    assert sent == []
    assert await audit_actions(attacker) == ["submit_email_collision"]


@pytest.mark.parametrize("runner", ["manual", "skip"])
async def test_a_link_for_it_does_not_verify(client, cleanup_test_users, monkeypatch, runner):
    """The link can predate the other person's first visit."""
    monkeypatch.setattr(settings, "launchpad_relink_runner", runner)
    victim, attacker = new_sid(), new_sid()
    await seed_pending(attacker, _synthetic(victim), f"tok-{attacker}")
    await seed_relinked(victim, new_email())

    response = await client.get(f"/api/verify?token=tok-{attacker}", follow_redirects=False)

    assert "verify_error=email_taken" in response.headers["location"]
    assert await relink_state(attacker) == "none"
    assert await db.fetch_verified_email(attacker) is None


async def test_an_ordinary_mailbox_on_that_domain_still_works(client, cleanup_test_users, sent):
    address = _synthetic("jane-" + new_sid())
    sid = new_sid()
    assert (await submit(client, sid, address)).status_code == 202
    assert sent == [address]


async def test_shared_mode_verifies_through_the_shared_portal(client, shared_mode):
    assert settings.verification_url_base == f"https://{PORTAL}/api/verify"
    sid = new_sid()
    await seed_pending(sid, new_email(), f"tok-{sid}")

    response = await client.get(f"/api/verify?token=tok-{sid}", follow_redirects=False)

    assert response.headers["location"] == f"https://{PORTAL}/?relinking=1"
