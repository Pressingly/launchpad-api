import json

import asyncpg
import pytest

from src import sync_smbs
from src.config import settings
from tests.conftest import TEST_ADMIN_DSN
from tests.shared_mode import (  # noqa: F401 (shared_mode is a fixture)
    ACTIVE, CORPORATE_IDS, OTHER, PAUSED, shared_mode,
)

NEW = {"key": "test-new", "corporate_id": "new-corp", "name": "New", "active": True}


def entry(key, active=True):
    return {"key": key, "corporate_id": CORPORATE_IDS[key], "name": key, "active": active}


async def _rows(conn):
    rows = await conn.fetch("SELECT smb_key, active FROM smbs WHERE smb_key LIKE 'test-%'")
    return {row["smb_key"]: row["active"] for row in rows}


async def _sync(entries, apply):
    return await sync_smbs.sync(TEST_ADMIN_DSN, sync_smbs.parse(json.dumps(entries)), apply=apply)


async def test_a_dry_run_reports_and_writes_nothing(shared_mode):
    before = await _rows(shared_mode)
    changes = await _sync([NEW, entry(ACTIVE)], apply=False)
    assert {line.split(":")[0] for line in changes} >= {"test-new", OTHER}
    assert await _rows(shared_mode) == before


async def test_apply_adds_updates_and_pauses_what_is_missing(shared_mode):
    entries = [NEW, entry(ACTIVE), entry(PAUSED, active=True)]
    await _sync(entries, apply=True)
    assert await _rows(shared_mode) == {
        "test-new": True, ACTIVE: True, PAUSED: True, OTHER: False,
    }
    assert await _sync(entries, apply=False) == []


@pytest.mark.parametrize("entries", [
    [],
    {},
    [NEW, NEW],
    [NEW, {**NEW, "key": "test-new2"}],
    [{**NEW, "key": "Test"}],
    [{**NEW, "key": "a.b"}],
    [{**NEW, "corporate_id": "a,b"}],
    [{**NEW, "corporate_id": ""}],
    [{**NEW, "active": "yes"}],
    [{**NEW, "typo": 1}],
    [{k: v for k, v in NEW.items() if k != "active"}],
])
def test_a_bad_file_is_refused(entries):
    with pytest.raises(sync_smbs.SyncRefused):
        sync_smbs.parse(json.dumps(entries))


async def test_the_service_role_can_read_the_list_but_not_change_it(shared_mode):
    conn = await asyncpg.connect(settings.db_dsn)
    try:
        assert await conn.fetchval("SELECT count(*) FROM smbs WHERE smb_key LIKE 'test-%'") == 3
        for statement in (
            "UPDATE smbs SET active = TRUE", "DELETE FROM smbs",
            "INSERT INTO smbs (smb_key, corporate_id, name, active) VALUES ('x', 'x', 'x', TRUE)",
        ):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await conn.execute(statement)
    finally:
        await conn.close()


def test_the_command_reports_what_it_did(tmp_path, monkeypatch, capsys):
    file = tmp_path / "smbs.json"
    file.write_text("[]")
    monkeypatch.setenv("MIGRATE_DATABASE_URL", TEST_ADMIN_DSN)
    assert sync_smbs.main([str(file)]) == 2
    file.write_text(json.dumps([NEW]))
    assert sync_smbs.main([str(file)]) == 0
    assert "dry run, nothing written" in capsys.readouterr().out
