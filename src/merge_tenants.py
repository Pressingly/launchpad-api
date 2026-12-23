"""Copy the tenants' foss_users rows into the shared database.

    MERGE_TARGET_DATABASE_URL=... BYTETECH_DSN=... ACME_DSN=... \\
      python -m src.merge_tenants --source bytetech=BYTETECH_DSN --source acme=ACME_DSN \\
        [--exclude acme:100234] [--apply]

Sources are given as <smb key>=<name of the environment variable holding its
DSN>, so no password lands in a process list. They are only ever read.

Prints a report and writes nothing without --apply. --apply refuses while the
report has any conflict: which of two rows is right is a human decision, made
either in the source or with --exclude, which leaves one person's row behind
(they verify again). Everything is written in one transaction.

The report names people by mPass ID. The only addresses it shows are the verified
ones on SYNTHETIC_EMAIL_DOMAIN, for a person to check: each must be that person's
own mailbox, not the placeholder address of somebody the script cannot know.

Pending verification
links are not carried over, because they point at the tenant's old portal; the
person asks for a new one.

Only foss_users is copied. The tenants' databases must be kept, because they hold
foss_users_audit (the consent record) and buzz_identities and buzz_agents (which
person each Buzz key belongs to, and which keys are revoked).
"""
import argparse
import asyncio
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, field

import asyncpg

from src.config import settings

TARGET_ENV = "MERGE_TARGET_DATABASE_URL"
TARGET = "(shared)"

COLUMNS = (
    "synthetic_id", "real_email", "display_name", "verified", "created_at",
    "updated_at", "verified_at", "relink_state", "relink_error",
)
# What makes two copies of a row the same person in the same state.
STATE = ("real_email", "display_name", "verified", "relink_state")


class MergeRefused(Exception):
    pass


@dataclass
class Plan:
    rows: list[dict] = field(default_factory=list)
    already_merged: int = 0
    per_smb: dict[str, int] = field(default_factory=dict)
    conflicts: list[str] = field(default_factory=list)
    to_check: list[str] = field(default_factory=list)


def build_plan(
    sources: dict[str, list[dict]],
    target: list[dict],
    excluded: set[tuple[str, str]],
    synthetic_domain: str,
) -> Plan:
    plan = Plan()
    kept = {
        smb: [row for row in rows if (smb, row["synthetic_id"]) not in excluded]
        for smb, rows in sources.items()
    }
    unused = excluded - {
        (smb, row["synthetic_id"]) for smb, rows in sources.items() for row in rows
    }
    for smb, mpass_id in sorted(unused):
        plan.conflicts.append(f"--exclude {smb}:{mpass_id} matches no row")

    in_target = {row["synthetic_id"]: row for row in target}
    homes: dict[str, list[str]] = defaultdict(list)
    for smb, rows in kept.items():
        plan.per_smb[smb] = len(rows)
        for row in rows:
            mpass_id = row["synthetic_id"]
            homes[mpass_id].append(smb)
            existing = in_target.get(mpass_id)
            if existing is None:
                plan.rows.append(row)
            elif all(existing[c] == row[c] for c in STATE):
                plan.already_merged += 1
            else:
                plan.conflicts.append(
                    f"mPass {mpass_id} ({smb}) is already in the shared database "
                    "with different data"
                )
    for mpass_id, smbs in sorted(homes.items()):
        if len(smbs) > 1:
            plan.conflicts.append(f"mPass {mpass_id} is in more than one SMB: {', '.join(smbs)}")

    everyone = [(TARGET, row) for row in target]
    everyone += [(smb, row) for smb, rows in kept.items() for row in rows]
    # Excluded people too: leaving a row behind does not free that person's address.
    known_ids: dict[str, set[str]] = defaultdict(set)
    for rows in (target, *sources.values()):
        for row in rows:
            known_ids[row["synthetic_id"].lower()].add(row["synthetic_id"])

    holders: dict[str, dict[str, str]] = defaultdict(dict)
    for where, row in everyone:
        if row["verified"]:
            holders[row["real_email"].lower()].setdefault(row["synthetic_id"], where)

    for people in holders.values():
        if len(people) > 1:
            named = ", ".join(f"{mpass_id} ({where})" for mpass_id, where in sorted(people.items()))
            plan.conflicts.append(f"one verified address, several people: mPass {named}")

    for address, people in holders.items():
        local_part, _, domain = address.rpartition("@")
        if domain != synthetic_domain.lower():
            continue
        for mpass_id, where in sorted(people.items()):
            plan.to_check.append(f"mPass {mpass_id} ({where}): {address}")
            others = known_ids.get(local_part, set()) - {mpass_id}
            if others:
                plan.conflicts.append(
                    f"mPass {mpass_id} ({where}) has verified the synthetic address of "
                    f"mPass {', '.join(sorted(others))}"
                )
    return plan


async def _read(conn: asyncpg.Connection) -> list[dict]:
    return [dict(row) for row in await conn.fetch(f"SELECT {', '.join(COLUMNS)} FROM foss_users")]


async def _read_source(dsn: str) -> list[dict]:
    conn = await asyncpg.connect(dsn, server_settings={"default_transaction_read_only": "on"})
    try:
        return await _read(conn)
    finally:
        await conn.close()


async def merge(
    target_dsn: str,
    source_dsns: dict[str, str],
    excluded: set[tuple[str, str]],
    *,
    apply: bool,
) -> Plan:
    if not settings.synthetic_email_domain:
        raise MergeRefused("SYNTHETIC_EMAIL_DOMAIN is required to check the addresses.")
    sources = {smb: await _read_source(dsn) for smb, dsn in source_dsns.items()}
    conn = await asyncpg.connect(target_dsn)
    try:
        async with conn.transaction(readonly=not apply):
            if apply:
                # Nobody may sign up between the check and the write.
                await conn.execute("LOCK TABLE foss_users IN SHARE ROW EXCLUSIVE MODE")
            listed = {row["smb_key"] for row in await conn.fetch("SELECT smb_key FROM smbs")}
            plan = build_plan(
                sources, await _read(conn), excluded, settings.synthetic_email_domain
            )
            for smb in sorted(set(sources) - listed):
                plan.conflicts.append(f"SMB {smb} is not in the shared database's smbs table")
            if apply and not plan.conflicts:
                placeholders = ", ".join(f"${i}" for i in range(1, len(COLUMNS) + 1))
                await conn.executemany(
                    f"INSERT INTO foss_users ({', '.join(COLUMNS)}) VALUES ({placeholders})",
                    [tuple(row[c] for c in COLUMNS) for row in plan.rows],
                )
            return plan
    finally:
        await conn.close()


def _pair(text: str, separator: str) -> tuple[str, str]:
    left, found, right = text.partition(separator)
    if not (left and found and right):
        raise MergeRefused(f"{text!r} is not of the form <smb>{separator}<value>")
    return left, right


def _dsn(variable: str) -> str:
    value = os.environ.get(variable, "")
    if not value:
        raise MergeRefused(f"{variable} is not set.")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--source", action="append", required=True, metavar="SMB=ENV_VAR")
    parser.add_argument("--exclude", action="append", default=[], metavar="SMB:MPASS_ID")
    parser.add_argument("--apply", action="store_true", help="write the rows")
    args = parser.parse_args(argv)
    try:
        pairs = [_pair(text, "=") for text in args.source]
        if len({smb for smb, _ in pairs}) != len(pairs):
            raise MergeRefused("the same SMB is given twice.")
        plan = asyncio.run(merge(
            _dsn(TARGET_ENV),
            {smb: _dsn(variable) for smb, variable in pairs},
            {_pair(text, ":") for text in args.exclude},
            apply=args.apply,
        ))
    except MergeRefused as exc:
        print(f"merge_tenants: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
        # The type only: a driver message can carry a DSN or a row.
        print(f"merge_tenants: {type(exc).__name__}: nothing was written.", file=sys.stderr)
        return 1

    for smb, count in plan.per_smb.items():
        print(f"{smb}: {count} people")
    print(f"already in the shared database: {plan.already_merged}")
    if plan.to_check:
        print(f"verified on {settings.synthetic_email_domain}; check each is the person's own mailbox:")
        for line in sorted(plan.to_check):
            print(f"  {line}")
    for conflict in plan.conflicts:
        print(f"CONFLICT: {conflict}")
    if plan.conflicts:
        print(f"merge_tenants: {len(plan.conflicts)} conflict(s); nothing written.")
        return 2
    outcome = "written" if args.apply else "to write; dry run, nothing written"
    print(f"merge_tenants: {len(plan.rows)} row(s) {outcome}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
