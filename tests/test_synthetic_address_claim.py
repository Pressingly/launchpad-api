"""Nobody may verify <an mPass id>@SYNTHETIC_EMAIL_DOMAIN: apps match accounts on
the email, so someone else's would sign them in as that person."""
import secrets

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


def _mpass_number() -> str:
    return "1" + "".join(secrets.choice("0123456789") for _ in range(15))


def _accented(sid: str) -> str:
    return sid.replace("e", "\u00e9", 1)


def _full_width(sid: str) -> str:
    return chr(ord(sid[0]) + 0xFEE0) + sid[1:]


@pytest.mark.parametrize("claim", [
    lambda known: _mpass_number(),
    _accented,
    _full_width,
], ids=["mpass-number-never-seen", "accented", "full-width"])
async def test_an_address_that_could_pass_for_a_synthetic_one_is_refused(
    client, cleanup_test_users, monkeypatch, sent, claim
):
    monkeypatch.setattr(settings, "launchpad_relink_runner", "skip")
    known, sid = new_sid(), new_sid()
    await seed_relinked(known, new_email())
    address = _synthetic(claim(known))

    assert (await submit(client, sid, address)).status_code == 202
    assert sent == []

    await seed_pending(sid, address, f"tok-{sid}")
    response = await client.get(f"/api/verify?token=tok-{sid}", follow_redirects=False)
    assert "verify_error=email_taken" in response.headers["location"]


@pytest.mark.parametrize("first_part", [
    "jane", "jane.doe", "o'brien", "jane+foss", "j", "2026", "100234",
    "123456789012345", "12345678901234567", "a1234567890123456",
])
async def test_ordinary_first_parts_are_mailed(client, cleanup_test_users, sent, first_part):
    address = _synthetic(first_part)
    assert (await submit(client, new_sid(), address)).status_code == 202
    assert [to for to, _ in sent] == [address]


@pytest.mark.parametrize("first_part", ["1234567890123456", "jos\u00e9"])
async def test_the_shape_rules_are_only_for_the_synthetic_domain(
    client, cleanup_test_users, sent, first_part
):
    await submit(client, new_sid(), f"{first_part}@example.com")
    assert len(sent) == 1


@pytest.mark.parametrize("change_case", [str, str.upper])
async def test_a_persons_own_synthetic_address_is_refused_with_a_reason(
    client, cleanup_test_users, monkeypatch, sent, change_case
):
    """Verified, it would make the gate send them to sign in again forever."""
    monkeypatch.setattr(settings, "launchpad_relink_runner", "skip")
    sid = new_sid()

    response = await submit(client, sid, change_case(_synthetic(sid)))

    assert response.status_code == 400
    assert "placeholder" in response.json()["detail"]
    assert sent == []
    assert await db.fetch_user(sid) is None

    # A link mailed before this check existed.
    await seed_pending(sid, _synthetic(sid), f"tok-{sid}")
    await client.get(f"/api/verify?token=tok-{sid}", follow_redirects=False)
    assert (await db.fetch_user(sid))["verified"] is False


async def _resend(client, sid):
    return await client.post(
        "/api/email/resend", headers={"X-Auth-Request-Preferred-Username": sid}
    )


@pytest.mark.parametrize("verified_by_other", [False, True])
async def test_resend_does_not_mail_what_submit_refused_to_mail(
    client, cleanup_test_users, sent, verified_by_other
):
    other, sid = new_sid(), new_sid()
    real = new_email()
    await seed_relinked(other, real)
    await submit(client, sid, real if verified_by_other else _synthetic(other))

    response = await _resend(client, sid)

    assert (response.status_code, response.json()) == (200, {"status": "ok"})
    assert sent == []


async def test_resend_still_mails_an_ordinary_address(client, cleanup_test_users, sent):
    sid, address = new_sid(), new_email()
    await submit(client, sid, address)
    await _resend(client, sid)
    assert [to for to, _ in sent] == [address, address]


async def test_someone_who_verified_one_earlier_is_left_alone(client, cleanup_test_users):
    colleague, sid = new_sid(), new_sid()
    await seed_relinked(sid, _synthetic(colleague))
    await seed_pending(colleague, new_email(), f"tok-{colleague}")

    me = await client.get("/api/me", headers={"X-Auth-Request-Preferred-Username": sid})

    assert me.json()["state"] == "verified"
