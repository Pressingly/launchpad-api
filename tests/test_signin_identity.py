"""POST /internal/signin/identity against the contract foss-signin-broker owns.

tests/contracts/launchpad-signin-identity.openapi.yaml is a copy from that repo;
its tests hold the broker to the same file."""
import logging
from pathlib import Path

import jsonschema
import pytest
import yaml

from src import db
from src.config import settings
from src.main import app
from tests.conftest import new_email, new_sid, seed_pending, seed_relinked
from tests.shared_mode import (  # noqa: F401 (shared_mode is a fixture)
    ACTIVE, BROKER_TOKEN, CORPORATE_IDS, PAUSED, UNLISTED_CORPORATE_ID, shared_mode,
)

CONTRACT = yaml.safe_load(
    (Path(__file__).parent / "contracts" / "launchpad-signin-identity.openapi.yaml").read_text()
)
(PATH, OPERATIONS), = CONTRACT["paths"].items()
RESPONSES = OPERATIONS["post"]["responses"]


async def ask(client, body, token=BROKER_TOKEN):
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    response = await client.post(PATH, json=body, headers=headers)
    if response.status_code != 422:
        documented = RESPONSES[str(response.status_code)]
        if "content" in documented:
            schema = documented["content"]["application/json"]["schema"]
            jsonschema.Draft202012Validator(
                {**schema, "components": CONTRACT["components"]}
            ).validate(response.json())
    return response


def query(mpass_id, corporate_id=CORPORATE_IDS[ACTIVE]):
    return {"mpass_id": mpass_id, "corporate_id": corporate_id}


def test_the_route_is_the_contracts_only_operation():
    assert list(OPERATIONS) == ["post"]
    methods = [route.methods for route in app.routes if getattr(route, "path", "") == PATH]
    assert methods == [{"POST"}]


async def test_a_verified_person_gets_their_address_byte_for_byte(client, shared_mode):
    sid, email = new_sid(), new_email("MiXed.Case+tag")
    await seed_relinked(sid, email)

    response = await ask(client, query(sid))

    assert response.status_code == 200
    assert response.json() == {**query(sid), "email_verified": True, "email": email}


@pytest.mark.parametrize("submitted", [False, True])
async def test_a_person_with_no_verified_address(client, shared_mode, submitted):
    sid = new_sid()
    if submitted:
        await seed_pending(sid, new_email(), f"tok-{sid}")

    response = await ask(client, query(sid))

    assert response.status_code == 200
    assert response.json() == {**query(sid), "email_verified": False, "email": None}


@pytest.mark.parametrize("corporate_id", [
    UNLISTED_CORPORATE_ID, CORPORATE_IDS[PAUSED], CORPORATE_IDS[ACTIVE].upper(), "",
])
async def test_an_smb_that_is_not_active_is_unknown(client, shared_mode, corporate_id):
    sid = new_sid()
    await seed_relinked(sid, new_email())

    response = await ask(client, query(sid, corporate_id))

    assert response.status_code == 404
    assert response.json() == {"error": "unknown_corporate"}


async def test_pausing_is_seen_by_the_next_call(client, shared_mode):
    sid = new_sid()
    assert (await ask(client, query(sid))).status_code == 200
    await shared_mode.execute("UPDATE smbs SET active = FALSE WHERE smb_key = $1", ACTIVE)
    assert (await ask(client, query(sid))).status_code == 404


async def _down(*_args, **_kwargs):
    raise ConnectionRefusedError("database is down")


@pytest.mark.parametrize("broken", ["get_pool", "fetch_verified_email"])
async def test_a_failed_lookup_is_503_never_unverified(client, shared_mode, monkeypatch, broken):
    sid = new_sid()
    await seed_relinked(sid, new_email())
    with monkeypatch.context() as outage:
        outage.setattr(db, broken, _down)
        response = await ask(client, query(sid))

    assert response.status_code == 503
    assert "email_verified" not in response.text


@pytest.mark.parametrize("token", [None, "", "wrong", BROKER_TOKEN + "x", "é"])
async def test_a_missing_or_wrong_token_is_401(client, shared_mode, token):
    headers = {} if token is None else {"Authorization": f"Bearer {token}".encode()}
    response = await client.post(PATH, content=b"not json", headers=headers)
    assert response.status_code == 401


async def test_an_unset_token_admits_nobody(client, shared_mode, monkeypatch):
    monkeypatch.setattr(settings, "launchpad_broker_token", "")
    assert (await ask(client, query(new_sid()), token="")).status_code == 401


@pytest.mark.parametrize("body", [
    {}, {"mpass_id": "1"}, {"corporate_id": "1"}, {**query("1"), "extra": 1},
    {"mpass_id": 1, "corporate_id": "1"}, [], "text", None,
])
async def test_a_body_off_the_contract_is_refused(client, shared_mode, body):
    schema = CONTRACT["components"]["schemas"]["IdentityQuery"]
    assert list(jsonschema.Draft202012Validator(schema).iter_errors(body))
    assert (await ask(client, body)).status_code == 422


async def test_the_address_is_never_logged(client, shared_mode, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    sid, email = new_sid(), new_email()
    await seed_relinked(sid, email)
    await ask(client, query(sid))
    with monkeypatch.context() as outage:
        outage.setattr(db, "get_pool", _down)
        await ask(client, query(sid))
    assert email not in caplog.text


async def test_the_route_does_not_exist_outside_shared_mode(client):
    response = await client.post(PATH, json=query("1"))
    assert response.status_code == 404
    assert response.json() == (await client.post("/internal/nothing")).json()
