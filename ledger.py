"""A simulated blockchain, kept in its own file (instance/ledger.db).

Each block stores a card's hash and the hash of the block before it, so
changing an old block breaks every link after it. No card details go in here.
This is a simulation: one computer holds the only copy, with no network,
mining or consensus.
"""
from datetime import datetime, timezone

from database import connect
from security import sha256_of

GENESIS = "0" * 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    number      INTEGER PRIMARY KEY,
    tx_id       TEXT NOT NULL UNIQUE,
    card_id     INTEGER NOT NULL UNIQUE,
    record_hash TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    block_hash  TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS blocks_no_update BEFORE UPDATE ON blocks
BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS blocks_no_delete BEFORE DELETE ON blocks
BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
"""


def create_ledger(path):
    with connect(path) as conn:
        conn.executescript(SCHEMA)


def _block_hash(block):
    return sha256_of({k: block[k] for k in block.keys() if k != "block_hash"})


def add_block(path, card_id, record_hash):
    """Append a block for a new card and return its transaction ID."""
    with connect(path) as conn:
        conn.execute("BEGIN IMMEDIATE")  # one writer at a time
        last = conn.execute(
            "SELECT number, block_hash FROM blocks ORDER BY number DESC LIMIT 1"
        ).fetchone()
        number = last["number"] + 1 if last else 1
        block = {
            "number": number,
            "tx_id": "TX-{:04d}".format(number),
            "card_id": card_id,
            "record_hash": record_hash,
            "prev_hash": last["block_hash"] if last else GENESIS,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        block["block_hash"] = _block_hash(block)
        conn.execute(
            "INSERT INTO blocks VALUES (:number, :tx_id, :card_id, :record_hash,"
            " :prev_hash, :created_at, :block_hash)", block)
    return block["tx_id"]


def get_block(path, card_id):
    with connect(path) as conn:
        return conn.execute(
            "SELECT * FROM blocks WHERE card_id = ?", (card_id,)).fetchone()


def chain_is_valid(path):
    """Recalculate every block hash and check every link."""
    previous = GENESIS
    with connect(path) as conn:
        for block in conn.execute("SELECT * FROM blocks ORDER BY number"):
            if block["prev_hash"] != previous or block["block_hash"] != _block_hash(block):
                return False
            previous = block["block_hash"]
    return True
