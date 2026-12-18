"""One serialized decision history per audience, on SQLite or PostgreSQL."""
from contextlib import contextmanager
import sqlite3
from typing import Iterator

from .errors import IntegrityError

DDL = (
    "CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS nonces (
       kid TEXT NOT NULL, nonce TEXT NOT NULL, expires BIGINT NOT NULL, PRIMARY KEY(kid,nonce))""",
    "CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(expires)",
    """CREATE TABLE IF NOT EXISTS trust (
       agent TEXT NOT NULL, origin TEXT NOT NULL, revision BIGINT NOT NULL, issuer TEXT NOT NULL,
       kid TEXT NOT NULL, policy TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(agent,origin))""",
    """CREATE TABLE IF NOT EXISTS grants (
       id TEXT PRIMARY KEY, owner TEXT NOT NULL, kid TEXT NOT NULL, policy TEXT NOT NULL, document TEXT NOT NULL,
       spent BIGINT NOT NULL DEFAULT 0 CHECK (spent >= 0))""",
    """CREATE TABLE IF NOT EXISTS revocations (
       target TEXT NOT NULL, identifier TEXT NOT NULL, revoked_at BIGINT NOT NULL,
       PRIMARY KEY(target,identifier))""",
    """CREATE TABLE IF NOT EXISTS traffic (
       agent TEXT NOT NULL, origin TEXT NOT NULL, operation TEXT NOT NULL,
       admitted BIGINT NOT NULL, PRIMARY KEY(agent,operation))""",
    "CREATE INDEX IF NOT EXISTS rate_agent ON traffic(agent,admitted,origin)",
    "CREATE INDEX IF NOT EXISTS rate_origin ON traffic(origin,admitted)",
    """CREATE TABLE IF NOT EXISTS orders (
       origin TEXT NOT NULL, order_id TEXT NOT NULL, grant_id TEXT NOT NULL,
       amount BIGINT NOT NULL, PRIMARY KEY(origin,order_id))""",
    """CREATE TABLE IF NOT EXISTS audit (
       seq BIGINT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, record TEXT NOT NULL)""",
)


class Tx:
    def __init__(self, conn, postgres: bool):
        self.conn, self.postgres = conn, postgres

    def run(self, sql: str, params=()):
        if self.postgres:
            sql = sql.replace("?", "%s")
        return self.conn.execute(sql, params)

    def get(self, sql: str, params=()):
        return self.run(sql, params).fetchone()

    def meta(self, name: str) -> str | None:
        row = self.get("SELECT value FROM metadata WHERE name=?", (name,))
        return row[0] if row else None

    def put(self, name: str, value: str):
        self.run("""INSERT INTO metadata(name,value) VALUES (?,?)
                    ON CONFLICT(name) DO UPDATE SET value=excluded.value""", (name, value))


class Store:
    """A fresh connection per transaction avoids state leaking between worker threads."""
    def __init__(self, location: str):
        self.location = location
        self.postgres = location.startswith(("postgresql://", "postgres://"))
        if not location or location == ":memory:" or ("://" in location and not self.postgres):
            raise ValueError("use a persistent SQLite path or a PostgreSQL DSN")

    @contextmanager
    def transaction(self, *, initialize=False) -> Iterator[Tx]:
        if self.postgres:
            import psycopg
            conn = psycopg.connect(self.location, connect_timeout=5)
        else:
            conn = sqlite3.connect(self.location, timeout=5, isolation_level=None)
        try:
            tx = Tx(conn, self.postgres)
            if self.postgres:
                tx.run("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                tx.run("SET LOCAL lock_timeout = '5s'")
                tx.run("SET LOCAL statement_timeout = '10s'")
                tx.run("SELECT pg_advisory_xact_lock(1096242000)")
            else:
                if initialize and tx.get("PRAGMA journal_mode=WAL")[0] != "wal":
                    raise IntegrityError("WAL required")
                tx.run("PRAGMA synchronous=FULL")
                tx.run("BEGIN IMMEDIATE")
            if initialize:
                for sql in DDL:
                    tx.run(sql)
            yield tx
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self, audience: str, signer: str, revision: int, policy_hash: str):
        with self.transaction(initialize=True) as tx:
            for name, value in (("schema", "1"), ("audience", audience), ("signer", signer)):
                previous = tx.meta(name)
                if previous is not None and previous != value:
                    raise IntegrityError("database identity mismatch")
                tx.put(name, value)
            current = int(tx.meta("revision") or 0)
            if revision < current or (current == revision and tx.meta("policy") != policy_hash):
                raise IntegrityError("policy rollback or revision collision")
            tx.put("revision", str(revision))
            tx.put("policy", policy_hash)
