"""One test for each live demo scenario in the plan, plus a few extra checks."""
import os
import re
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app  # noqa: E402
from tamper import tamper  # noqa: E402

PASSWORD = "demo-password-1"
CARD = {"full_name": "Alice Sharma", "job_title": "Software Developer",
        "email": "alice@example.com", "phone": "+91 00000 00000"}


class Browser:
    """A test browser that fills in the hidden form token like a real page."""

    def __init__(self, data_dir):
        self.client = create_app(str(data_dir)).test_client()

    def get(self, url):
        return self.client.get(url)

    def post(self, url, **form):
        page = self.client.get("/login").get_data(as_text=True)
        form["csrf_token"] = re.search(r'name="csrf_token" value="(\w+)"', page).group(1)
        return self.client.post(url, data=form)

    def sign_in(self, username):
        self.post("/register", username=username, password=PASSWORD)
        return self.post("/login", username=username, password=PASSWORD)


def rows(data_dir, file, table):
    conn = sqlite3.connect(str(data_dir / file))
    conn.row_factory = sqlite3.Row
    found = conn.execute("SELECT * FROM " + table).fetchall()
    conn.close()
    return found


def edit(data_dir, file, sql):
    conn = sqlite3.connect(str(data_dir / file))
    with conn:
        conn.executescript(sql)
    conn.close()


@pytest.fixture
def alice(tmp_path):
    browser = Browser(tmp_path)
    browser.sign_in("alice")
    browser.post("/cards/new", **CARD)
    return browser


def test_01_register_stores_only_a_password_hash(tmp_path):
    Browser(tmp_path).post("/register", username="alice", password=PASSWORD)
    user = rows(tmp_path, "cards.db", "users")[0]
    assert user["password_hash"].startswith("$argon2id$")
    assert PASSWORD.encode() not in (tmp_path / "cards.db").read_bytes()


def test_02_valid_login_is_granted(tmp_path):
    browser = Browser(tmp_path)
    assert browser.sign_in("alice").status_code == 302
    assert browser.get("/").status_code == 200


@pytest.mark.parametrize("username,password", [("alice", "wrong"), ("nobody", PASSWORD)])
def test_03_incorrect_login_is_denied(tmp_path, username, password):
    browser = Browser(tmp_path)
    browser.post("/register", username="alice", password=PASSWORD)
    response = browser.post("/login", username=username, password=password)
    assert response.status_code == 401
    assert b"Access denied" in response.data
    assert browser.get("/").status_code == 302


def test_04_card_is_saved_to_the_database(alice, tmp_path):
    card = rows(tmp_path, "cards.db", "cards")[0]
    assert card["full_name"] == "Alice Sharma"


def test_05_sensitive_fields_are_ciphertext(alice, tmp_path):
    for file in ("cards.db", "ledger.db"):
        content = (tmp_path / file).read_bytes()
        assert CARD["email"].encode() not in content
        assert CARD["phone"].encode() not in content


def test_06_owner_sees_decrypted_details(alice):
    details = alice.get("/api/cards/1").get_json()
    assert details == dict(CARD, id=1)
    assert CARD["email"] in alice.get("/cards/1").get_data(as_text=True)


def test_07_another_user_is_denied(alice, tmp_path):
    bob = Browser(tmp_path)
    bob.sign_in("bob")
    for url in ("/cards/1", "/api/cards/1", "/api/cards/1/verify"):
        response = bob.get(url)
        assert response.status_code == 403
        assert CARD["email"].encode() not in response.data


def test_08_blockchain_reference_is_generated(alice, tmp_path):
    alice.post("/cards/new", **CARD)
    first, second = rows(tmp_path, "ledger.db", "blocks")
    assert (first["tx_id"], second["tx_id"]) == ("TX-0001", "TX-0002")
    assert len(first["record_hash"]) == 64
    assert second["prev_hash"] == first["block_hash"]
    assert alice.get("/api/cards/1/verify").get_json()["verified"] is True


def test_09_modified_record_is_detected(alice, tmp_path):
    tamper(1, data_dir=str(tmp_path))
    assert alice.get("/api/cards/1/verify").get_json()["verified"] is False
    assert b"Modification detected" in alice.get("/cards/1").data
    tamper(1, undo=True, data_dir=str(tmp_path))
    assert alice.get("/api/cards/1/verify").get_json()["verified"] is True


def test_10_data_survives_a_restart(alice, tmp_path):
    restarted = Browser(tmp_path)
    restarted.post("/login", username="alice", password=PASSWORD)
    assert restarted.get("/api/cards/1").get_json()["email"] == CARD["email"]
    assert restarted.get("/api/cards/1/verify").get_json()["verified"] is True


def test_changed_ciphertext_is_not_decrypted(alice, tmp_path):
    edit(tmp_path, "cards.db", "UPDATE cards SET email_encrypted = phone_encrypted")
    page = alice.get("/cards/1").get_data(as_text=True)
    assert "Cannot be decrypted" in page and "Modification detected" in page


def test_ledger_rejects_edits_and_notices_forced_ones(alice, tmp_path):
    with pytest.raises(sqlite3.IntegrityError):
        edit(tmp_path, "ledger.db", "UPDATE blocks SET record_hash = 'x'")
    edit(tmp_path, "ledger.db",
         "DROP TRIGGER blocks_no_update; UPDATE blocks SET created_at = 'x'")
    result = alice.get("/api/cards/1/verify").get_json()
    assert result["chain_valid"] is False and result["verified"] is False


def test_pages_need_a_login(alice, tmp_path):
    visitor = Browser(tmp_path)
    assert visitor.get("/cards/1").status_code == 302
    assert visitor.get("/api/cards/1").status_code == 401


def test_form_without_token_is_rejected(tmp_path):
    client = create_app(str(tmp_path)).test_client()
    form = {"username": "alice", "password": PASSWORD}
    assert client.post("/register", data=form).status_code == 400
