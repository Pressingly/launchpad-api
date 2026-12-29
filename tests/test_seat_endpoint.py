"""GET /api/seat: the signed-in person's Appbox seat, for the portal.

The seat is keyed by the Cognito `sub`, which oauth2-proxy forwards as
X-Auth-Request-User — NOT the mPass number that /api/me returns. A person may
hold several Lago subscriptions over time; they hold a seat while any of their
rows is active.
"""
import uuid
from datetime import datetime

import pytest

from src import db
from src.config import settings


def _ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None

PUBLIC_PEM = "-----BEGIN PUBLIC KEY-----\nstub\n-----END PUBLIC KEY-----"


@pytest.fixture
async def seats_on(monkeypatch, admin_conn):
    # /api/seat exists only while the seats feature is on; the key is what turns
    # it on, but reading never verifies anything, so a stub value is enough here.
    monkeypatch.setattr(settings, "lago_webhook_public_key", PUBLIC_PEM)
    monkeypatch.setattr(settings, "appbox_get_url", "")
    monkeypatch.setattr(settings, "appbox_manage_url", "")
    yield admin_conn
    await admin_conn.execute("DELETE FROM seats WHERE cognito_sub LIKE 'test_%'")


async def _add_seat(conn, sub, status="active", plan_code="appbox_monthly_4_usd",
                    started_at="2026-12-01T00:00:00Z", ends_at=None):
    await conn.execute(
        """
        INSERT INTO seats (lago_subscription_id, cognito_sub, plan_code, status, started_at, ends_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        """,
        f"test_{uuid.uuid4()}", sub, plan_code, status, _ts(started_at), _ts(ends_at),
    )


async def _get(client, sub=None):
    headers = {}
    if sub is not None:
        headers["X-Auth-Request-User"] = sub
    return await client.get("/api/seat", headers=headers)


def _sub():
    return f"test_{uuid.uuid4()}"


async def test_the_route_does_not_exist_until_the_seats_feature_is_on(client, monkeypatch):
    monkeypatch.setattr(settings, "lago_webhook_public_key", "")
    response = await _get(client, _sub())
    assert response.status_code == 404


async def test_a_person_with_an_active_seat(client, seats_on):
    sub = _sub()
    await _add_seat(seats_on, sub, status="active", started_at="2026-12-01T00:00:00Z")

    response = await _get(client, sub)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "active"
    assert body["since"] == "2026-12-01T00:00:00+00:00"
    assert body["ends_at"] is None
    assert body["plan_code"] == "appbox_monthly_4_usd"
    assert response.headers["cache-control"] == "no-store"


async def test_a_person_with_no_seat_at_all(client, seats_on):
    response = await _get(client, _sub())

    assert response.status_code == 200
    assert response.json()["status"] == "none"
    assert response.json()["since"] is None


async def test_a_person_whose_only_seat_is_terminated_is_ended(client, seats_on):
    sub = _sub()
    await _add_seat(seats_on, sub, status="terminated",
                    started_at="2026-12-01T00:00:00Z", ends_at="2026-12-20T00:00:00Z")

    body = (await _get(client, sub)).json()

    assert body["status"] == "ended"
    assert body["ends_at"] == "2026-12-20T00:00:00+00:00"


async def test_one_active_seat_outweighs_an_older_terminated_one(client, seats_on):
    sub = _sub()
    await _add_seat(seats_on, sub, status="terminated",
                    started_at="2026-11-01T00:00:00Z", ends_at="2026-11-30T00:00:00Z")
    await _add_seat(seats_on, sub, status="active", started_at="2026-12-01T00:00:00Z")

    body = (await _get(client, sub)).json()

    assert body["status"] == "active"
    assert body["since"] == "2026-12-01T00:00:00+00:00"
    assert body["ends_at"] is None


async def test_the_most_recent_terminated_seat_wins_when_none_is_active(client, seats_on):
    sub = _sub()
    await _add_seat(seats_on, sub, status="terminated",
                    started_at="2026-10-01T00:00:00Z", ends_at="2026-10-31T00:00:00Z")
    await _add_seat(seats_on, sub, status="terminated",
                    started_at="2026-12-01T00:00:00Z", ends_at="2026-12-20T00:00:00Z")

    body = (await _get(client, sub)).json()

    assert body["status"] == "ended"
    assert body["ends_at"] == "2026-12-20T00:00:00+00:00"


async def test_one_persons_seat_is_never_shown_to_another(client, seats_on):
    mine, yours = _sub(), _sub()
    await _add_seat(seats_on, mine, status="active")

    assert (await _get(client, yours)).json()["status"] == "none"


async def test_the_browser_cannot_ask_for_another_subject(client, seats_on):
    """Only the edge header is trusted. A query string or cookie is not identity."""
    sub = _sub()
    await _add_seat(seats_on, sub, status="active")
    other = _sub()

    response = await client.get(
        f"/api/seat?sub={sub}",
        headers={"X-Auth-Request-User": other, "Cookie": f"sub={sub}"},
    )

    assert response.json()["status"] == "none"


async def test_a_request_without_the_identity_header_is_refused(client, seats_on):
    assert (await _get(client, None)).status_code == 400


async def test_the_links_are_present_only_when_configured(client, seats_on, monkeypatch):
    sub = _sub()
    await _add_seat(seats_on, sub)

    no_links = (await _get(client, sub)).json()
    assert no_links["links"] == {}

    monkeypatch.setattr(settings, "appbox_get_url", "https://askii.example/buy")
    monkeypatch.setattr(settings, "appbox_manage_url", "https://askii.example/manage")
    with_links = (await _get(client, sub)).json()
    assert with_links["links"] == {
        "get_appbox": "https://askii.example/buy",
        "manage": "https://askii.example/manage",
    }


async def test_a_database_outage_is_a_503_not_a_wrong_answer(client, seats_on, monkeypatch):
    async def _boom():
        raise OSError("pool down")

    monkeypatch.setattr(db, "get_pool", _boom)
    response = await _get(client, _sub())
    assert response.status_code == 503
