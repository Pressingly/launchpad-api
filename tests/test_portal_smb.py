"""What the portal page is told in shared mode: your own SMB's apps, nobody else's."""
import json

import pytest

from src import db
from src.config import settings
from tests.conftest import new_sid
from tests.shared_mode import (  # noqa: F401 (shared_mode is a fixture)
    ACTIVE, CORPORATE_IDS, OTHER, PAUSED, PORTAL, UNLISTED_CORPORATE_ID, shared_mode,
)

APPS = {
    ACTIVE: {"plane": "pm", "twenty": "crm"},
    OTHER: {"plane": "pm", "outline": "docs"},
    PAUSED: {"plane": "pm"},
}


@pytest.fixture
async def apps(shared_mode):  # noqa: F811
    for key, value in APPS.items():
        await shared_mode.execute(
            "UPDATE smbs SET apps = $2::jsonb WHERE smb_key = $1", key, json.dumps(value)
        )


async def _ask(client, corporate_id, path="/api/smb", **headers):
    identity = {"X-Auth-Request-Preferred-Username": new_sid()}
    if corporate_id is not None:
        identity["X-Auth-Request-Groups"] = corporate_id
    return await client.get(path, headers={**identity, **headers})


@pytest.mark.parametrize("smb", [ACTIVE, OTHER])
async def test_a_person_gets_the_name_and_apps_of_their_own_smb(client, apps, smb):
    response = await _ask(client, CORPORATE_IDS[smb])

    assert response.status_code == 200
    assert response.json() == {
        "name": smb,
        "apps": {app: f"https://{label}.{smb}.{PORTAL}" for app, label in APPS[smb].items()},
    }
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("smb,other", [(ACTIVE, OTHER), (OTHER, ACTIVE)])
async def test_nothing_the_browser_sends_gets_another_smbs_list(client, apps, smb, other):
    own = (await _ask(client, CORPORATE_IDS[smb])).json()
    other_id = CORPORATE_IDS[other]

    for path in (f"/api/smb?smb={other}", f"/api/smb?corporate_id={other_id}&key={other}&name={other}"):
        response = await _ask(
            client, CORPORATE_IDS[smb], path,
            **{
                "Host": f"docs.{other}.{PORTAL}",
                "X-Forwarded-Host": f"docs.{other}.{PORTAL}",
                "X-Forwarded-Uri": f"/?smb={other}",
                "Referer": f"https://docs.{other}.{PORTAL}/",
                "Cookie": f"smb={other}; corporate_id={other_id}",
                "X-Smb": other,
                "X-Corporate-Id": other_id,
            },
        )
        assert response.json() == own
        assert other not in response.text and other_id not in response.text


@pytest.mark.parametrize("corporate_id", [
    None,
    "",
    UNLISTED_CORPORATE_ID,
    CORPORATE_IDS[PAUSED],
    ACTIVE,
    CORPORATE_IDS[ACTIVE].upper(),
    f"{CORPORATE_IDS[ACTIVE]},{CORPORATE_IDS[OTHER]}",
])
async def test_without_exactly_one_active_smb_there_is_no_list(client, apps, corporate_id):
    response = await _ask(client, corporate_id)

    assert response.status_code == 403
    assert response.json()["error"] == "smb_access_denied"
    assert "apps" not in response.json()


async def test_a_repeated_groups_header_gets_no_list(client, apps):
    headers = [("X-Auth-Request-Groups", CORPORATE_IDS[key]) for key in (ACTIVE, OTHER)]
    assert (await client.get("/api/smb", headers=headers)).status_code == 403


async def test_an_unreadable_list_is_not_reported_as_no_smb(client, apps, monkeypatch):
    async def down():
        raise ConnectionRefusedError("database is down")

    with monkeypatch.context() as outage:
        outage.setattr(db, "get_pool", down)
        response = await _ask(client, CORPORATE_IDS[ACTIVE])

    assert response.status_code == 503


async def test_a_single_smb_install_has_no_such_route(client, apps, monkeypatch):
    monkeypatch.setattr(settings, "launchpad_shared_mode", False)
    assert (await _ask(client, CORPORATE_IDS[ACTIVE])).status_code == 404


async def test_api_me_does_not_mention_the_smb(client, apps):
    """The page of single-SMB installs reads /api/me; its answer stays as it was."""
    response = await _ask(client, CORPORATE_IDS[ACTIVE], "/api/me")
    assert set(response.json()) == {"state", "mpass_id"}
