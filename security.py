"""Password hashing, field encryption and record hashing."""
import base64
import hashlib
import json
import os

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_hasher = PasswordHasher()  # Argon2id, with a new random salt for every password
_DUMMY_HASH = _hasher.hash("no-such-user")


class DecryptionError(Exception):
    """The ciphertext was changed, moved, or encrypted with another key."""


# --- Passwords: one-way, can be checked but never read back -----------------

def hash_password(password):
    return _hasher.hash(password)


def check_password(stored_hash, password):
    """Pass stored_hash=None for an unknown user, so both cases take as long."""
    try:
        matches = _hasher.verify(stored_hash or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return matches and stored_hash is not None


# --- Keys: kept in files outside the database -------------------------------

def load_or_create_key(path):
    """Return the 32-byte key stored at path, creating it on first use."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(path, "rb") as f:
            key = f.read()
        if len(key) != 32:
            raise ValueError("Key file {} is damaged".format(path))
        return key
    key = os.urandom(32)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


# --- Card fields: two-way, AES-256-GCM --------------------------------------

def _context(owner_id, field):
    # Ties a ciphertext to its owner and column, so it cannot be pasted
    # into another user's card or another field.
    return "user:{}|field:{}".format(owner_id, field).encode()


def encrypt_field(key, plaintext, owner_id, field):
    nonce = os.urandom(12)  # must be different for every encryption
    ciphertext = AESGCM(key).encrypt(
        nonce, plaintext.encode(), _context(owner_id, field))
    return base64.b64encode(nonce + ciphertext).decode()


def decrypt_field(key, stored, owner_id, field):
    try:
        raw = base64.b64decode(stored, validate=True)
        return AESGCM(key).decrypt(
            raw[:12], raw[12:], _context(owner_id, field)).decode()
    except (InvalidTag, ValueError) as error:
        raise DecryptionError(field) from error


def flip_one_bit(stored):
    """Return the stored value with one bit of its ciphertext changed."""
    raw = bytearray(base64.b64decode(stored))
    raw[12] ^= 1
    return base64.b64encode(raw).decode()


# --- Integrity: SHA-256 fingerprint of a whole record -----------------------

def sha256_of(record):
    """Hash a dict. Sorted keys mean the same data always gives the same hash."""
    text = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()
