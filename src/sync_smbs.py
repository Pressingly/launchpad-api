"""Fill the smbs table from a reviewed JSON file.

    MIGRATE_DATABASE_URL=... python -m src.sync_smbs smbs.json [--apply]

The file is the whole list:

    [{"key": "acme", "corporate_id": "<uuid>", "name": "Acme", "active": true}]

An SMB missing from the file is paused, never deleted, and keeps its corporate
ID. To rename one, list the new key with the corporate ID and the old key, paused,
with any other unused value. Prints what would change
and writes nothing without --apply. Uses the migration role because the service's
own role may only read the table: a leaked service credential must not be able to
let an SMB in.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import asyncpg
from pydantic import BaseModel, ConfigDict, Field, StrictBool, TypeAdapter, ValidationError

from src.migrate import DSN_ENV


class SmbEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(pattern=r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    # The broker accepts exactly this shape (foss-signin-broker central.py).
    corporate_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
    name: str = Field(min_length=1)
    active: StrictBool


class SyncRefused(Exception):
    pass


def parse(text: str) -> list[SmbEntry]:
    try:
        entries = TypeAdapter(list[SmbEntry]).validate_python(json.loads(text))
    except (ValueError, ValidationError) as exc:
        raise SyncRefused(f"the file is not a list of SMBs: {exc}") from exc
    if not entries:
        raise SyncRefused("the file lists no SMBs; that would pause every one of them.")
    for field in ("key", "corporate_id"):
        values = [getattr(entry, field) for entry in entries]
        repeated = sorted({value for value in values if values.count(value) > 1})
        if repeated:
            raise SyncRefused(f"{field} used by more than one SMB: {', '.join(repeated)}")
    return entries


async def sync(dsn: str, entries: list[SmbEntry], *, apply: bool) -> list[str]:
    """Returns one line per change."""
    conn = await asyncpg.connect(dsn)
    try:
        async with conn.transaction(readonly=not apply):
            if apply:
                await conn.execute("LOCK TABLE smbs IN SHARE ROW EXCLUSIVE MODE")
            current = {
                row["smb_key"]: (row["corporate_id"], row["name"], row["active"])
                for row in await conn.fetch("SELECT * FROM smbs")
            }
            wanted = {e.key: (e.corporate_id, e.name, e.active) for e in entries}
            for key, (corporate_id, name, _) in current.items():
                wanted.setdefault(key, (corporate_id, name, False))

            owners: dict[str, list[str]] = {}
            for key, (corporate_id, _, _) in sorted(wanted.items()):
                owners.setdefault(corporate_id, []).append(key)
            for corporate_id, keys in owners.items():
                if len(keys) > 1:
                    raise SyncRefused(
                        f"corporate ID {corporate_id} would belong to {' and '.join(keys)}. "
                        "An SMB missing from the file keeps its corporate ID; to give it to "
                        "another key, list the old key too, paused, with a different value."
                    )
            if apply:
                # Two SMBs may swap IDs, and the column is unique row by row.
                await conn.execute(
                    "UPDATE smbs SET corporate_id = 'moving-' || md5(smb_key)"
                    " WHERE smb_key = ANY($1::text[])",
                    [key for key, old in current.items() if wanted[key][0] != old[0]],
                )

            changes = []
            for key, new in sorted(wanted.items()):
                old = current.get(key)
                if old == new:
                    continue
                changes.append(f"{key}: {old or 'not listed'} -> {new}")
                if apply:
                    await conn.execute(
                        """
                        INSERT INTO smbs (smb_key, corporate_id, name, active)
                        VALUES ($1, $2, $3, $4)
                        ON CONFLICT (smb_key) DO UPDATE
                        SET corporate_id = EXCLUDED.corporate_id, name = EXCLUDED.name,
                            active = EXCLUDED.active, updated_at = now()
                        """,
                        key, *new,
                    )
            return changes
    finally:
        await conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("file", type=Path)
    parser.add_argument("--apply", action="store_true", help="write the changes")
    args = parser.parse_args(argv)
    dsn = os.environ.get(DSN_ENV, "")
    if not dsn:
        print(f"sync_smbs: {DSN_ENV} is required.", file=sys.stderr)
        return 2
    try:
        changes = asyncio.run(sync(dsn, parse(args.file.read_text()), apply=args.apply))
    except SyncRefused as exc:
        print(f"sync_smbs: {exc}", file=sys.stderr)
        return 2
    except (OSError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
        print(f"sync_smbs: {type(exc).__name__}: nothing was written.", file=sys.stderr)
        return 1
    for change in changes:
        print(change)
    print(f"sync_smbs: {len(changes)} change(s) {'written' if args.apply else 'found; dry run, nothing written'}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
