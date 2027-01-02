from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .driver_client import (
    ALLOW,
    MANAGED,
    GuardClient,
    has_alternate_streams,
    move_file,
    private_directories,
)

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_DB_BYTES = 128 * 1024 * 1024
MAX_RECORDS = 512
UNRESOLVED = ("pending", "rollback_pending")
RESERVED_NAMES = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])(?:\.|$)", re.IGNORECASE)
UUID = re.compile(r"[a-f0-9]{32}")


def leaf(name: str) -> str:
    if (not name or len(name.encode("utf-16-le")) > 300 or name.startswith((".", " ")) or
            name.endswith((".", " ")) or RESERVED_NAMES.match(name) or
            any(ord(c) < 32 or c in '<>:/\\|?*"~' for c in name)):
        raise ValueError(f"Invalid direct-child Guard file name: {name!r}")
    return name


def _digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _plain_file(path: Path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_file_attributes & 0x4e00 or
            has_alternate_streams(path)):
        raise OSError(f"Expected an ordinary, single-link file with no additional streams: {path}")
    return info


def _contents(path: Path) -> bytes | None:
    try:
        info = _plain_file(path)
    except FileNotFoundError:
        return None
    if info.st_size > MAX_FILE_BYTES:
        raise ValueError(f"Guard file exceeds {MAX_FILE_BYTES} bytes: {path}")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE_BYTES + 1)
        after = os.fstat(stream.fileno())
    if (len(data) != info.st_size or after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns or
            after.st_ino != info.st_ino):
        raise OSError(f"File changed while reading: {path}")
    return data


def _sync_stage(path: Path, data: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _remove_stage(path: Path) -> None:
    try:
        _plain_file(path)
    except FileNotFoundError:
        return
    path.unlink()


@contextmanager
def open_journal():
    with GuardClient(control=True) as client, private_directories() as (root, native, storage):
        database = storage / "transactions.sqlite3"
        for file in (database, *storage.glob("transactions.sqlite3-*")):
            try:
                _plain_file(file)
            except FileNotFoundError:
                pass
        with closing(sqlite3.connect(database, timeout=0)) as db:
            db.row_factory = sqlite3.Row
            if db.execute("PRAGMA journal_mode = DELETE").fetchone()[0] != "delete":
                raise OSError("Guard could not select a persistent rollback journal.")
            db.execute("PRAGMA synchronous = EXTRA")
            db.execute("PRAGMA secure_delete = ON")
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            limit = MAX_DB_BYTES // page_size
            if db.execute(f"PRAGMA max_page_count = {limit}").fetchone()[0] != limit:
                raise OSError("Existing Guard database exceeds its size limit.")
            with db:
                db.execute("""CREATE TABLE IF NOT EXISTS transactions (
                    id TEXT PRIMARY KEY, created TEXT NOT NULL, updated TEXT NOT NULL,
                    operation TEXT NOT NULL, source TEXT NOT NULL, destination TEXT,
                    original BLOB, before_hash TEXT, after_hash TEXT,
                    phase TEXT NOT NULL, error TEXT)""")
            yield Journal(db, root, native, storage, client)


class Journal:
    def __init__(self, db: sqlite3.Connection, root: Path, native: str, storage: Path,
                 client: GuardClient) -> None:
        self.db, self.root, self.native, self.storage, self.client = db, root, native, storage, client

    def _get(self, transaction: str):
        if not UUID.fullmatch(transaction):
            raise ValueError("Invalid Guard transaction ID.")
        row = self.db.execute("SELECT * FROM transactions WHERE id = ?", (transaction,)).fetchone()
        if row is None:
            raise ValueError(f"Unknown Guard transaction: {transaction}")
        return row

    def list(self) -> list[dict]:
        return [dict(row) for row in self.db.execute("""SELECT id, created, updated, operation, source,
                destination, before_hash, after_hash, phase, error FROM transactions ORDER BY rowid DESC""")]

    def _status(self, row, phase: str, error: str | None = None) -> dict:
        with self.db:
            self.db.execute("UPDATE transactions SET updated = ?, phase = ?, error = ? WHERE id = ?",
                            (_timestamp(), phase, error, row["id"]))
        return {"id": row["id"], "phase": phase, "error": error}

    def _verify_backup(self, row) -> None:
        if _digest(row["original"]) != row["before_hash"]:
            raise OSError(f"Guard backup SHA256 mismatch: {row['id']}")

    def _observed(self, row) -> tuple[str | None, ...]:
        names = (row["source"], row["destination"]) if row["destination"] is not None else (row["source"],)
        return tuple(_digest(_contents(self.root / leaf(name))) for name in names)

    def _expected(self, row, *, before: bool) -> tuple[str | None, ...]:
        if row["operation"] == "rename":
            checksum = row["before_hash"]
            return (checksum, None) if before else (None, checksum)
        return (row["before_hash"] if before else row["after_hash"],)

    def _change(self, row, data: bytes | None, *, rollback: bool) -> None:
        self._verify_backup(row)
        source = leaf(row["source"])
        destination = leaf(row["destination"]) if row["destination"] is not None else ""
        original = self.root / source
        other = self.root / destination
        stage = self.storage / (row["id"] + ".stage")
        if self._observed(row) != self._expected(row, before=not rollback):
            raise OSError(f"Guard file no longer matches the recorded state: {row['id']}")
        stage_needed = data is not None and not destination
        if stage_needed:
            _sync_stage(stage, data)
        self.client.policy(MANAGED, ALLOW, ALLOW, self.native)
        try:
            if self._observed(row) != self._expected(row, before=not rollback):
                raise OSError(f"The file changed before Guard could authorize it: {row['id']}")
            with self.client.transaction(self.native + "\\" + source,
                                         self.native + "\\" + destination if destination else ""):
                if destination:
                    move_file(other, original) if rollback else move_file(original, other)
                elif stage_needed:
                    move_file(stage, original, replace=(row["after_hash"] if rollback else row["before_hash"]) is not None)
                else:
                    original.unlink()
        finally:
            self.client.policy(ALLOW, ALLOW, ALLOW)
        if self._observed(row) != self._expected(row, before=rollback):
            raise OSError(f"Guard file verification after the change failed: {row['id']}")

    def apply(self, operation: str, name: str, argument: Path | str | None) -> dict:
        if self.db.execute("SELECT 1 FROM transactions WHERE phase IN (?, ?) LIMIT 1", UNRESOLVED).fetchone():
            raise ValueError("Guard has an interrupted transaction; inspect and recover it before writing.")
        if self.db.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] >= MAX_RECORDS:
            raise ValueError("Guard journal record limit reached; explicitly forget a resolved transaction.")
        name = leaf(name)
        before = _contents(self.root / name)
        before_hash = _digest(before)
        after, destination = None, None
        if operation == "write":
            with argument.open("rb") as contents:
                after = contents.read(MAX_FILE_BYTES + 1)
            if len(after) > MAX_FILE_BYTES:
                raise ValueError(f"New content exceeds {MAX_FILE_BYTES} bytes.")
            if before == after:
                return {"phase": "unchanged"}
        elif before is None:
            raise FileNotFoundError(self.root / name)
        elif operation == "rename":
            destination = leaf(argument)
            if destination.casefold() == name.casefold() or _contents(self.root / destination) is not None:
                raise ValueError("Rename destination must be absent and have a different name.")
        transaction, now = uuid4().hex, _timestamp()
        with self.db:
            self.db.execute("""INSERT INTO transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL)""",
                            (transaction, now, now, operation, name, destination, before, before_hash,
                             before_hash if destination else _digest(after)))
        row = self._get(transaction)
        try:
            self._change(row, after, rollback=False)
        except (OSError, ValueError) as error:
            self._status(row, "pending", str(error))
            raise OSError(f"Guard change not verified; transaction {transaction}: {error}") from error
        return self._status(row, "applied")

    def rollback(self, transaction: str) -> dict:
        row = self._get(transaction)
        if row["phase"] != "applied":
            raise ValueError("Only an applied transaction can be rolled back. Recover interrupted work first.")
        try:
            self._verify_backup(row)
            if self._observed(row) != self._expected(row, before=False):
                raise OSError("Current file content differs from the recorded post-change state.")
            self._status(row, "rollback_pending")
        except (OSError, ValueError) as error:
            self._status(row, "applied", str(error))
            raise OSError(f"Rollback refused; backup retained for {transaction}: {error}") from error
        try:
            self._change(row, row["original"], rollback=True)
        except (OSError, ValueError) as error:
            self._status(row, "rollback_pending", str(error))
            raise OSError(f"Rollback not verified; backup retained for {transaction}: {error}") from error
        return self._status(row, "rolled_back")

    def recover(self, transaction: str) -> dict:
        row = self._get(transaction)
        phase = row["phase"]
        if phase not in UNRESOLVED:
            raise ValueError("Only an interrupted transaction needs recovery.")
        try:
            self._verify_backup(row)
            observed = self._observed(row)
            if observed == self._expected(row, before=True):
                result = "aborted" if phase == "pending" else "rolled_back"
            elif observed == self._expected(row, before=False):
                result = "applied"
            else:
                raise OSError("File state matches neither recorded state; no file was touched.")
            _remove_stage(self.storage / (transaction + ".stage"))
        except (OSError, ValueError) as error:
            self._status(row, phase, str(error))
            raise OSError(f"Recovery not verified; backup retained for {transaction}: {error}") from error
        return self._status(row, result)

    def forget(self, transaction: str) -> dict:
        row = self._get(transaction)
        if row["phase"] not in ("aborted", "rolled_back", "applied"):
            raise ValueError("Cannot discard an unresolved transaction.")
        _remove_stage(self.storage / (transaction + ".stage"))
        with self.db:
            self.db.execute("DELETE FROM transactions WHERE id = ?", (transaction,))
        return {"id": transaction, "phase": "forgotten"}
