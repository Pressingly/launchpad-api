"""Seeding for the shared-mode tests: two companies, one of them paused on
demand, and the requests Traefik sends for them."""
import asyncpg
import pytest

from src import gate, smbs
from src.config import settings
from tests.conftest import TEST_ADMIN_DSN

PORTAL = "appbox.askii.ai"
BROKER_TOKEN = "broker-token-for-tests-" + "x" * 20
ACTIVE, OTHER, PAUSED = "test-active", "test-other", "test-paused"
CORPORATE_IDS = {
    ACTIVE: "11111111-aaaa-4aaa-8aaa-111111111111",
    OTHER: "22222222-bbbb-4bbb-8bbb-222222222222",
    PAUSED: "33333333-cccc-4ccc-8ccc-333333333333",
}
UNLISTED_CORPORATE_ID = "44444444-dddd-4ddd-8ddd-444444444444"


@pytest.fixture
async def shared_mode(monkeypatch, cleanup_test_users):
    monkeypatch.setattr(settings, "launchpad_shared_mode", True)
    monkeypatch.setattr(settings, "launchpad_broker_token", BROKER_TOKEN)
    monkeypatch.setattr(settings, "platform_domain", PORTAL)
    monkeypatch.setattr(settings, "platform_protocol", "https")
    gate._clear_cache()
    smbs.directory.clear()
    conn = await asyncpg.connect(TEST_ADMIN_DSN)
    try:
        await conn.execute("DELETE FROM smbs WHERE smb_key LIKE 'test-%'")
        await conn.executemany(
            "INSERT INTO smbs (smb_key, corporate_id, name, active) VALUES ($1, $2, $1, $3)",
            [(key, corporate_id, key != PAUSED) for key, corporate_id in CORPORATE_IDS.items()],
        )
        yield conn
        await conn.execute("DELETE FROM smbs WHERE smb_key LIKE 'test-%'")
    finally:
        await conn.close()
        gate._clear_cache()
        smbs.directory.clear()


def gate_headers(sid: str, email: str, smb_key: str, corporate_id: str, **extra) -> dict:
    """What launchpad-api receives from Traefik with trustForwardHeader: false."""
    return {
        "X-Auth-Request-Preferred-Username": sid,
        "X-Auth-Request-Email": email,
        "X-Auth-Request-Groups": corporate_id,
        "X-Forwarded-Host": f"docs.{smb_key}.{PORTAL}",
        "X-Forwarded-For": "35.191.0.1",
        "X-Forwarded-Proto": "http",
        "X-Forwarded-Uri": "/",
        "Accept": "text/html",
        **extra,
    }
