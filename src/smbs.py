"""The SMBs a shared launchpad-api serves.

Everything that needs an SMB goes through `directory`, so the gate (host -> SMB
-> corporate ID) and the sign-in broker's lookup (corporate ID -> SMB) can never
use two lists that disagree. Rows are written by src/sync_smbs.py; a later feed
from foss-portal replaces that writer, or this class, and nothing else.
"""
import json
import time
from dataclasses import dataclass
from typing import Optional, Protocol

from src import db
from src.config import settings


@dataclass(frozen=True)
class Smb:
    key: str
    corporate_id: str
    name: str
    active: bool
    apps: dict[str, str]  # app -> first label of its address


class SmbDirectory(Protocol):
    """Both lookups return None for an SMB that is not listed and raise when the
    list cannot be read. A failed lookup must never look like "not listed"."""

    async def by_key(self, key: str) -> Optional[Smb]: ...

    async def by_corporate_id(self, corporate_id: str) -> Optional[Smb]: ...


class PostgresSmbDirectory:
    def __init__(self) -> None:
        self._by_key: dict[str, tuple[Smb, float]] = {}

    async def by_key(self, key: str) -> Optional[Smb]:
        """Remembered for GATE_CACHE_TTL_SECONDS, like the gate's per-user state:
        the edge asks on every request. Only listed SMBs are remembered, so the
        memo cannot outgrow the table whatever hosts are asked for."""
        now = time.monotonic()
        hit = self._by_key.get(key)
        if hit is not None and hit[1] > now:
            return hit[0]
        self._by_key.pop(key, None)
        smb = await self._fetch("smb_key", key)
        if smb is not None:
            self._by_key[key] = (smb, now + settings.gate_cache_ttl_seconds)
        return smb

    async def by_corporate_id(self, corporate_id: str) -> Optional[Smb]:
        return await self._fetch("corporate_id", corporate_id)

    async def _fetch(self, column: str, value: str) -> Optional[Smb]:
        pool = await db.get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT smb_key, corporate_id, name, active, apps FROM smbs WHERE {column} = $1",
                value,
            )
        if row is None:
            return None
        return Smb(
            row["smb_key"], row["corporate_id"], row["name"], row["active"],
            json.loads(row["apps"]),
        )

    def clear(self) -> None:
        self._by_key.clear()


directory: SmbDirectory = PostgresSmbDirectory()
