"""The lock in shared mode: nobody gets into another SMB's apps."""
import pytest

from src import db, gate, shared, smbs
from src.config import settings
from src.main import app
from tests.conftest import new_email, new_sid, seed_pending, seed_relinked
from tests.shared_mode import (  # noqa: F401 (shared_mode is a fixture)
    ACTIVE, CORPORATE_IDS, OTHER, PAUSED, PORTAL, UNLISTED_CORPORATE_ID, gate_headers,
    shared_mode,
)

UNKNOWN = "test-unknown"
PEOPLE = {**CORPORATE_IDS, UNKNOWN: UNLISTED_CORPORATE_ID}


async def _verified_person() -> tuple[str, str]:
    sid, email = new_sid(), new_email()
    await seed_relinked(sid, email)
    return sid, email


async def _ask(client, headers):
    return await client.get("/api/authz", headers=headers, follow_redirects=False)


def _assert_denied(response):
    assert response.status_code == 403
    assert response.json()["error"] == "smb_access_denied"


@pytest.mark.parametrize("host_smb", [ACTIVE, OTHER, PAUSED, UNKNOWN])
@pytest.mark.parametrize("person_smb", [ACTIVE, OTHER, PAUSED, UNKNOWN])
async def test_only_an_active_smbs_own_people_get_in(client, shared_mode, person_smb, host_smb):
    sid, email = await _verified_person()

    response = await _ask(client, gate_headers(sid, email, host_smb, PEOPLE[person_smb]))

    if person_smb == host_smb and host_smb in (ACTIVE, OTHER):
        assert response.status_code == 200
    else:
        _assert_denied(response)


@pytest.mark.parametrize("groups", [
    None,
    "",
    f"{CORPORATE_IDS[ACTIVE]},{CORPORATE_IDS[OTHER]}",
    f"{CORPORATE_IDS[ACTIVE]},",
    f"{CORPORATE_IDS[ACTIVE]},{CORPORATE_IDS[ACTIVE]}",
    CORPORATE_IDS[ACTIVE].upper(),
    CORPORATE_IDS[ACTIVE][:-1],
    ACTIVE,
])
async def test_anything_but_exactly_one_matching_corporate_id_is_refused(
    client, shared_mode, groups
):
    sid, email = await _verified_person()
    headers = gate_headers(sid, email, ACTIVE, groups or "")
    if groups is None:
        del headers["X-Auth-Request-Groups"]

    _assert_denied(await _ask(client, headers))


@pytest.mark.parametrize("repeated", ["X-Auth-Request-Groups", "X-Forwarded-Host"])
async def test_a_repeated_header_is_refused(client, shared_mode, repeated):
    sid, email = await _verified_person()
    headers = gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE])

    _assert_denied(await _ask(client, [*headers.items(), (repeated, headers[repeated])]))


@pytest.mark.parametrize("host", [
    "",
    PORTAL,
    f"{ACTIVE}.{PORTAL}",
    f"a.docs.{ACTIVE}.{PORTAL}",
    f".{ACTIVE}.{PORTAL}",
    f"docs.{ACTIVE}.{PORTAL}.",
    f"docs.{ACTIVE}.{PORTAL}.evil.com",
    f"docs.{ACTIVE}.evil-{PORTAL}",
    f"docs.{ACTIVE}.appboxXaskii.ai",
    f"docs.{ACTIVE}.{PORTAL}, docs.{OTHER}.{PORTAL}",
    f"docs.{ACTIVE}.{PORTAL}:x",
    f"docs.{ACTIVE}.{PORTAL}@evil.com",
    f"docs/{ACTIVE}.{PORTAL}",
])
async def test_a_host_of_any_other_shape_is_refused(client, shared_mode, host):
    sid, email = await _verified_person()
    headers = gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE], **{"X-Forwarded-Host": host})

    _assert_denied(await _ask(client, headers))


async def test_a_missing_host_is_refused(client, shared_mode):
    sid, email = await _verified_person()
    headers = gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE])
    del headers["X-Forwarded-Host"]

    _assert_denied(await _ask(client, headers))


@pytest.mark.parametrize("host,key", [
    (f"docs.acme.{PORTAL}", "acme"),
    (f"DOCS.Acme.{PORTAL.upper()}:443", "acme"),
    (f"docs-mcp.a-b.{PORTAL}", "a-b"),
    (f"docs.acme.{PORTAL}\n", None),
])
def test_smb_key_from_host(monkeypatch, host, key):
    monkeypatch.setattr(settings, "platform_domain", PORTAL)
    assert shared.smb_key_from_host(host) == key


@pytest.mark.parametrize("forwarded_for", [None, "203.0.113.9, 35.191.0.1"])
async def test_the_gate_refuses_to_run_behind_a_traefik_that_trusts_client_headers(
    client, shared_mode, forwarded_for
):
    """Two addresses mean trustForwardHeader: true, where X-Forwarded-Host may be
    the client's own text. See tests/test_traefik_forwardauth.py."""
    sid, email = await _verified_person()
    headers = gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE])
    del headers["X-Forwarded-For"]
    if forwarded_for:
        headers["X-Forwarded-For"] = forwarded_for

    response = await _ask(client, headers)

    assert response.status_code == 503
    assert response.json()["error"] == "gate_misconfigured"


async def _database_down(*_args, **_kwargs):
    raise ConnectionRefusedError("database is down")


async def test_database_down_refuses_the_right_person_too(client, shared_mode, monkeypatch):
    sid, email = await _verified_person()
    with monkeypatch.context() as outage:
        outage.setattr(db, "get_pool", _database_down)
        response = await _ask(client, gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE]))

    assert response.status_code == 503


async def test_remembered_answers_never_open_another_smb_while_the_database_is_down(
    client, shared_mode, monkeypatch
):
    sid, email = await _verified_person()
    own = gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE])
    assert (await _ask(client, own)).status_code == 200
    other_host = {**own, "X-Forwarded-Host": f"docs.{OTHER}.{PORTAL}"}

    with monkeypatch.context() as outage:
        outage.setattr(db, "get_pool", _database_down)
        assert (await _ask(client, own)).status_code == 200  # within GATE_CACHE_TTL_SECONDS
        _assert_denied(await _ask(client, {**own, "X-Auth-Request-Groups": CORPORATE_IDS[OTHER]}))
        assert (await _ask(client, other_host)).status_code == 503


async def test_pausing_an_smb_takes_effect_when_the_memo_expires(
    client, shared_mode, monkeypatch
):
    monkeypatch.setattr(settings, "gate_cache_ttl_seconds", 0)
    sid, email = await _verified_person()
    headers = gate_headers(sid, email, ACTIVE, CORPORATE_IDS[ACTIVE])
    assert (await _ask(client, headers)).status_code == 200

    await shared_mode.execute("UPDATE smbs SET active = FALSE WHERE smb_key = $1", ACTIVE)

    _assert_denied(await _ask(client, headers))


async def test_unknown_smbs_are_not_remembered(client, shared_mode):
    assert await smbs.directory.by_key(UNKNOWN) is None
    assert smbs.directory._by_key == {}


async def test_an_unverified_person_is_sent_to_the_shared_portal(client, shared_mode):
    sid = new_sid()
    synthetic = f"{sid}@{settings.synthetic_email_domain}"

    response = await _ask(client, gate_headers(sid, synthetic, ACTIVE, CORPORATE_IDS[ACTIVE]))

    assert response.status_code == 302
    assert response.headers["location"] == f"https://{PORTAL}/?collect=1"


async def test_a_stale_session_signs_in_again_on_the_same_app_over_https(client, shared_mode):
    """Traefik reports its own plain-HTTP hop in X-Forwarded-Proto here."""
    sid, _ = await _verified_person()
    synthetic = f"{sid}@{settings.synthetic_email_domain}"

    response = await _ask(client, gate_headers(sid, synthetic, ACTIVE, CORPORATE_IDS[ACTIVE]))

    host = f"docs.{ACTIVE}.{PORTAL}"
    assert response.status_code == 302
    assert response.headers["location"] == (
        f"https://{host}/oauth2/sign_in?rd=https%3A%2F%2F{host}%2F"
    )


async def test_verification_goes_through_the_shared_portal(client, shared_mode):
    assert settings.verification_url_base == f"https://{PORTAL}/api/verify"
    sid = new_sid()
    await seed_pending(sid, new_email(), f"tok-{sid}")

    response = await client.get(f"/api/verify?token=tok-{sid}", follow_redirects=False)

    assert response.headers["location"] == f"https://{PORTAL}/?relinking=1"


async def test_shared_mode_is_off_by_default_and_then_the_smb_is_not_looked_at(
    client, cleanup_test_users
):
    assert settings.launchpad_shared_mode is False
    gate._clear_cache()
    sid, email = await _verified_person()

    response = await _ask(client, gate_headers(sid, email, UNKNOWN, "someone-else"))

    assert response.status_code == 200


async def test_the_lock_runs_before_the_missing_identity_branch(client, shared_mode):
    """A session without an mPass id is redirected to sign in, but not on a host
    that belongs to another SMB."""
    headers = gate_headers("", new_email(), OTHER, CORPORATE_IDS[ACTIVE])

    _assert_denied(await _ask(client, headers))
    own = {**headers, "X-Auth-Request-Groups": CORPORATE_IDS[OTHER]}
    assert (await _ask(client, own)).status_code == 302


async def test_the_service_checks_its_shared_settings_when_it_starts(monkeypatch):
    monkeypatch.setattr(settings, "launchpad_shared_mode", True)
    monkeypatch.setattr(settings, "launchpad_broker_token", "")
    with pytest.raises(RuntimeError, match="LAUNCHPAD_BROKER_TOKEN"):
        async with app.router.lifespan_context(app):
            pass


@pytest.mark.parametrize("token,domain,starts", [
    ("x" * 32, "askii.ai", True),
    ("x" * 31, "askii.ai", False),
    ("", "askii.ai", False),
    ("x" * 32, "", False),
])
def test_shared_mode_refuses_to_start_half_configured(monkeypatch, token, domain, starts):
    monkeypatch.setattr(settings, "launchpad_shared_mode", True)
    monkeypatch.setattr(settings, "launchpad_broker_token", token)
    monkeypatch.setattr(settings, "synthetic_email_domain", domain)
    if starts:
        shared.require_settings()
    else:
        with pytest.raises(RuntimeError):
            shared.require_settings()


def test_settings_bind_to_their_environment_variables(monkeypatch):
    from src.config import Settings

    monkeypatch.setenv("LAUNCHPAD_SHARED_MODE", "true")
    monkeypatch.setenv("LAUNCHPAD_BROKER_TOKEN", "from-env")
    loaded = Settings()
    assert (loaded.launchpad_shared_mode, loaded.launchpad_broker_token) == (True, "from-env")
