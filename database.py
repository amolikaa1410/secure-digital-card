"""The main local database: users and cards (instance/cards.db)."""
import sqlite3
from contextlib import contextmanager

from security import sha256_of

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cards (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id        INTEGER NOT NULL REFERENCES users(id),
    full_name       TEXT NOT NULL,
    job_title       TEXT NOT NULL,
    email_encrypted TEXT NOT NULL,
    phone_encrypted TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
"""


@contextmanager
def connect(path):
    """Open the database; save on success, undo everything on an error."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def create_tables(path):
    with connect(path) as conn:
        conn.executescript(SCHEMA)


def card_hash(card):
    """Fingerprint of the card row exactly as it is stored, ciphertext included."""
    return sha256_of(dict(card))
