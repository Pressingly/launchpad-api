"""Nobody may verify <someone else's mPass id>@SYNTHETIC_EMAIL_DOMAIN: apps match
accounts on the email, so it would sign them in as that person."""
import pytest

from src import db, email_sender
from src.config import settings
from tests.conftest import (
    audit_actions, new_email, new_sid, relink_state, seed_pending, seed_relinked, submit,
)


def _synthetic(sid: str) -> str:
    return f"{sid}@{settings.synthetic_email_domain}"


@pytest.fixture
def sent(monkeypatch):
    """The (address, token) of every verification mail."""
    messages = []

    async def record(**kwargs):
        messages.append((kwargs["to_email"], kwargs["verification_token"]))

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
    assert (await db.fetch_user(attacker))["verified"] is False


async def test_an_ordinary_mailbox_on_that_domain_still_verifies(
    client, cleanup_test_users, monkeypatch, sent
):
    monkeypatch.setattr(settings, "launchpad_relink_runner", "skip")
    colleague, sid = new_sid(), new_sid()
    await seed_relinked(colleague, new_email())
    # Even one that merely starts with somebody's mPass id.
    address = _synthetic(f"{colleague}.jane")

    assert (await submit(client, sid, address)).status_code == 202
    (to, token), = sent
    assert to == address
    response = await client.get(f"/api/verify?token={token}", follow_redirects=False)

    assert "?verified=1" in response.headers["location"]
    user = await db.fetch_user(sid)
    assert (user["real_email"], user["verified"]) == (address, True)


async def test_the_same_first_part_on_another_domain_is_not_affected(
    client, cleanup_test_users, sent
):
    colleague, sid = new_sid(), new_sid()
    await seed_relinked(colleague, new_email())
    await submit(client, sid, f"{colleague}@example.com")
    assert len(sent) == 1


async def test_a_persons_own_synthetic_address_is_treated_as_before(
    client, cleanup_test_users, sent
):
    sid = new_sid()
    await submit(client, sid, _synthetic(sid))
    assert len(sent) == 1


async def test_someone_who_verified_one_earlier_is_left_alone(client, cleanup_test_users):
    colleague, sid = new_sid(), new_sid()
    await seed_relinked(sid, _synthetic(colleague))
    await seed_pending(colleague, new_email(), f"tok-{colleague}")

    me = await client.get("/api/me", headers={"X-Auth-Request-Preferred-Username": sid})

    assert me.json()["state"] == "verified"
