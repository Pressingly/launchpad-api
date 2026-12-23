"""The merge, against throwaway databases on the suite's own server."""
import asyncio
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest

from src import merge_tenants, migrate
from src.config import settings
from tests.conftest import TEST_ADMIN_DSN

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
DATABASES = ("merge_target", "merge_a", "merge_b")


def dsn(database):
    return urlunsplit(urlsplit(TEST_ADMIN_DSN)._replace(path=f"/{database}"))


@pytest.fixture
async def databases(admin_conn):
    for name in DATABASES:
        await admin_conn.execute(f"DROP DATABASE IF EXISTS {name}")
        await admin_conn.execute(f"CREATE DATABASE {name}")
    connections = {}
    for name in DATABASES:
        connections[name] = await asyncpg.connect(dsn(name))
        await connections[name].execute(migrate.SCHEMA_PATH.read_text())
    await connections["merge_target"].execute(
        "INSERT INTO smbs (smb_key, corporate_id, name, active)"
        " VALUES ('a', 'corp-a', 'A', TRUE), ('b', 'corp-b', 'B', TRUE)"
    )
    yield connections
    for name, conn in connections.items():
        await conn.close()
        await admin_conn.execute(f"DROP DATABASE {name}")


async def add(conn, mpass_id, email, verified=True, token=None):
    await conn.execute(
        """
        INSERT INTO foss_users (synthetic_id, real_email, display_name, verified, relink_state,
                                verification_token, verification_expires, created_at, verified_at)
        VALUES ($1, $2, 'Name', $3, $4, $5, $6, $6, $7)
        """,
        mpass_id, email, verified, "relinked" if verified else "none", token, NOW,
        NOW if verified else None,
    )


async def merge(apply, excluded=()):
    return await merge_tenants.merge(
        dsn("merge_target"), {"a": dsn("merge_a"), "b": dsn("merge_b")}, set(excluded),
        apply=apply,
    )


async def merged(databases):
    return {
        row["synthetic_id"]: row
        for row in await databases["merge_target"].fetch("SELECT * FROM foss_users")
    }


async def test_a_dry_run_writes_nothing_and_apply_writes_every_row(databases):
    await add(databases["merge_a"], "1", "One@example.com")
    await add(databases["merge_b"], "2", "two@example.com", verified=False, token="hash")

    plan = await merge(apply=False)
    assert (plan.conflicts, len(plan.rows)) == ([], 2)
    assert await merged(databases) == {}

    await merge(apply=True)
    rows = await merged(databases)
    assert rows["1"]["real_email"] == "One@example.com"
    assert (rows["1"]["verified"], rows["1"]["verified_at"], rows["1"]["created_at"]) == (
        True, NOW, NOW,
    )
    assert (rows["2"]["verified"], rows["2"]["verification_token"]) == (False, None)

    again = await merge(apply=True)
    assert (again.conflicts, again.rows, again.already_merged) == ([], [], 2)


async def _same_address_twice(databases):
    await add(databases["merge_a"], "1", "Same@example.com")
    await add(databases["merge_b"], "2", "same@example.com")
    return ["1 (a)", "2 (b)"]


async def _address_already_in_target(databases):
    await add(databases["merge_target"], "9", "same@example.com")
    await add(databases["merge_a"], "1", "same@example.com")
    return ["1 (a)", "9 ((shared))"]


async def _person_in_two_smbs(databases):
    await add(databases["merge_a"], "1", "one@example.com")
    await add(databases["merge_b"], "1", "one@example.com")
    return ["mPass 1 is in more than one SMB: a, b"]


async def _someone_elses_synthetic_address(databases):
    await add(databases["merge_a"], "1", f"2@{settings.synthetic_email_domain}")
    await add(databases["merge_b"], "2", "two@example.com", verified=False)
    return ["mPass 1 (a) has verified the synthetic address of mPass 2"]


async def _changed_since_an_earlier_merge(databases):
    await add(databases["merge_target"], "1", "new@example.com")
    await add(databases["merge_a"], "1", "old@example.com")
    return ["mPass 1 (a) is already in the shared database"]


async def _smb_not_listed(databases):
    await databases["merge_target"].execute("DELETE FROM smbs WHERE smb_key = 'b'")
    return ["SMB b is not in"]


@pytest.mark.parametrize("arrange", [
    _same_address_twice, _address_already_in_target, _person_in_two_smbs,
    _someone_elses_synthetic_address, _changed_since_an_earlier_merge, _smb_not_listed,
])
async def test_a_conflict_is_reported_and_blocks_every_write(databases, arrange):
    await add(databases["merge_a"], "bystander", "bystander@example.com")
    expected = await arrange(databases)
    before = await merged(databases)

    plan = await merge(apply=True)

    assert len(plan.conflicts) == 1
    for text in expected:
        assert text in plan.conflicts[0]
    assert "@" not in plan.conflicts[0]
    assert await merged(databases) == before


async def test_two_unverified_claims_on_one_address_are_not_a_conflict(databases):
    await add(databases["merge_a"], "1", "same@example.com", verified=False)
    await add(databases["merge_b"], "2", "same@example.com")
    assert (await merge(apply=True)).conflicts == []


async def test_exclude_leaves_one_row_behind(databases):
    await add(databases["merge_a"], "1", "one@example.com")
    await add(databases["merge_b"], "1", "other@example.com")

    assert (await merge(apply=True, excluded=[("b", "1")])).conflicts == []
    assert (await merged(databases))["1"]["real_email"] == "one@example.com"

    assert "matches no row" in (await merge(apply=False, excluded=[("b", "77")])).conflicts[0]


def _row(mpass_id, email, verified=True):
    return {
        "synthetic_id": mpass_id, "real_email": email, "display_name": None,
        "verified": verified, "relink_state": "relinked" if verified else "none",
    }


def _plan(sources, excluded=()):
    return merge_tenants.build_plan(
        sources, [], set(excluded), settings.synthetic_email_domain
    )


def test_excluding_the_owner_does_not_hide_that_their_address_was_taken():
    sources = {
        "a": [_row("1", f"2@{settings.synthetic_email_domain}")],
        "b": [_row("2", "two@example.com")],
    }
    expected = ["mPass 1 (a) has verified the synthetic address of mPass 2"]
    assert _plan(sources).conflicts == expected
    assert _plan(sources, [("b", "2")]).conflicts == expected
    # Leaving behind the person who took it does settle it.
    assert _plan(sources, [("a", "1")]).conflicts == []


def test_an_id_is_matched_whatever_its_case():
    plan = _plan({
        "a": [_row("1", f"abc@{settings.synthetic_email_domain}")],
        "b": [_row("ABC", "two@example.com")],
    })
    assert plan.conflicts == ["mPass 1 (a) has verified the synthetic address of mPass ABC"]


def test_every_verified_address_on_the_synthetic_domain_is_listed_to_check():
    domain = settings.synthetic_email_domain
    plan = _plan({
        "a": [_row("1", f"Jane@{domain}"), _row("2", "two@example.com")],
        "b": [_row("3", f"9999999999999999@{domain}"), _row("4", f"x@{domain}", verified=False)],
    })
    assert plan.conflicts == []
    assert plan.to_check == [f"mPass 1 (a): jane@{domain}", f"mPass 3 (b): 9999999999999999@{domain}"]


async def test_the_command_prints_the_addresses_to_check(databases, monkeypatch, capsys):
    await add(databases["merge_a"], "1", f"jane@{settings.synthetic_email_domain}")
    monkeypatch.setenv("MERGE_TARGET_DATABASE_URL", dsn("merge_target"))
    monkeypatch.setenv("A_DSN", dsn("merge_a"))
    # main() runs its own event loop.
    assert await asyncio.to_thread(merge_tenants.main, ["--source", "a=A_DSN"]) == 0
    assert f"mPass 1 (a): jane@{settings.synthetic_email_domain}" in capsys.readouterr().out


async def test_a_source_database_cannot_be_written(databases, monkeypatch):
    async def write(conn):
        await conn.execute("DELETE FROM foss_users")

    monkeypatch.setattr(merge_tenants, "_read", write)
    with pytest.raises(asyncpg.ReadOnlySQLTransactionError):
        await merge_tenants._read_source(dsn("merge_a"))


async def test_apply_waits_for_a_sign_up_in_progress_and_then_sees_it(databases, admin_conn):
    """Without the table lock the plan is made before the sign-up commits."""
    await add(databases["merge_a"], "1", f"2@{settings.synthetic_email_domain}")
    sign_up = databases["merge_target"].transaction()
    await sign_up.start()
    await add(databases["merge_target"], "2", "two@example.com", verified=False)

    merging = asyncio.create_task(merge(apply=True))
    async with asyncio.timeout(10):
        while not merging.done() and not await admin_conn.fetchval(
            "SELECT count(*) FROM pg_stat_activity"
            " WHERE datname = 'merge_target' AND wait_event_type = 'Lock'"
        ):
            await asyncio.sleep(0.02)
    await sign_up.commit()

    assert len((await merging).conflicts) == 1
    assert set(await merged(databases)) == {"2"}


def test_the_command_needs_its_databases_from_the_environment(monkeypatch, capsys):
    monkeypatch.delenv("MERGE_TARGET_DATABASE_URL", raising=False)
    assert merge_tenants.main(["--source", "a=NOT_SET"]) == 2
    assert merge_tenants.main(["--source", "a"]) == 2
    monkeypatch.setenv("MERGE_TARGET_DATABASE_URL", "postgresql://u:hunter2@127.0.0.1:1/x")
    monkeypatch.setenv("A_DSN", "postgresql://u:hunter2@127.0.0.1:1/x")
    assert merge_tenants.main(["--source", "a=A_DSN"]) == 1
    assert "hunter2" not in capsys.readouterr().err
