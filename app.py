"""Secure Digital Card: the web app and its backend API."""
import hmac
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)

import ledger
from database import card_hash, connect, create_tables
from security import (DecryptionError, check_password, decrypt_field,
                      encrypt_field, flip_one_bit,
                      hash_password, load_or_create_key)

HERE = os.path.dirname(os.path.abspath(__file__))


def create_app(data_dir=None):
    data_dir = data_dir or os.path.join(HERE, "instance")
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    cards_db = os.path.join(data_dir, "cards.db")
    ledger_db = os.path.join(data_dir, "ledger.db")
    create_tables(cards_db)
    ledger.create_ledger(ledger_db)
    encryption_key = load_or_create_key(os.path.join(data_dir, "encryption.key"))

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=load_or_create_key(os.path.join(data_dir, "session.key")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=64 * 1024,
    )

    # --- Runs around every request ------------------------------------------

    @app.before_request
    def load_user_and_check_form():
        g.user = None
        if "user_id" in session:
            with connect(cards_db) as conn:
                g.user = conn.execute(
                    "SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if request.method == "POST":
            # Only accept forms that our own pages produced (CSRF protection).
            sent = request.form.get("csrf_token", "")
            if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()) or not sent:
                abort(400, "This form has expired. Go back, reload the page and try again.")

    @app.after_request
    def no_caching(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def template_helpers():
        def csrf_token():
            return session.setdefault("csrf", secrets.token_hex(16))
        return {"csrf_token": csrf_token}

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                if request.path.startswith("/api/"):
                    abort(401, "Please log in first.")
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def show_error(error):
        if request.path.startswith("/api/"):
            return jsonify(error=error.description), error.code
        return render_template("error.html", error=error), error.code

    # --- Registration and login ---------------------------------------------

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not 3 <= len(username) <= 40:
                flash("Username must be 3 to 40 characters.", "error")
            elif not 8 <= len(password) <= 128:
                flash("Password must be 8 to 128 characters.", "error")
            else:
                try:
                    with connect(cards_db) as conn:
                        conn.execute(
                            "INSERT INTO users (username, password_hash, created_at)"
                            " VALUES (?, ?, ?)",
                            (username, hash_password(password), now()))
                except sqlite3.IntegrityError:
                    flash("That username is already taken.", "error")
                else:
                    flash("Account created. You can log in now.", "ok")
                    return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            with connect(cards_db) as conn:
                user = conn.execute(
                    "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            stored_hash = user["password_hash"] if user else None
            if check_password(stored_hash, request.form.get("password", "")):
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("cards"))
            # Same message for both cases, so it does not reveal who has an account.
            flash("Access denied: wrong username or password.", "error")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # --- Cards ---------------------------------------------------------------

    def get_own_card(card_id):
        """Access control: every route that shows a card goes through here."""
        with connect(cards_db) as conn:
            card = conn.execute("SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
        if card is None:
            abort(404, "There is no card with this number.")
        if card["owner_id"] != g.user["id"]:
            abort(403, "This card belongs to another user.")
        return card

    def decrypt(card, field):
        try:
            return decrypt_field(
                encryption_key, card[field + "_encrypted"], card["owner_id"], field)
        except DecryptionError:
            return None

    def verify(card):
        """Compare the stored card with the hash written when it was created."""
        block = ledger.get_block(ledger_db, card["id"])
        current = card_hash(card)
        chain_ok = ledger.chain_is_valid(ledger_db)
        return {
            "transaction_id": block["tx_id"] if block else None,
            "ledger_hash": block["record_hash"] if block else None,
            "current_hash": current,
            "chain_valid": chain_ok,
            "verified": bool(block and chain_ok and block["record_hash"] == current),
        }

    @app.get("/")
    @login_required
    def cards():
        with connect(cards_db) as conn:
            rows = conn.execute(
                "SELECT id, full_name, job_title FROM cards WHERE owner_id = ? ORDER BY id",
                (g.user["id"],)).fetchall()
        return render_template("cards.html", cards=rows)

    @app.route("/cards/new", methods=["GET", "POST"])
    @login_required
    def new_card():
        if request.method == "POST":
            form = {name: request.form.get(name, "").strip()
                    for name in ("full_name", "job_title", "email", "phone")}
            if not all(form.values()) or max(map(len, form.values())) > 200:
                flash("Fill in all four fields, up to 200 characters each.", "error")
                return render_template("new_card.html")
            owner = g.user["id"]
            # If the ledger write fails, the card is not saved either.
            with connect(cards_db) as conn:
                card_id = conn.execute(
                    "INSERT INTO cards (owner_id, full_name, job_title,"
                    " email_encrypted, phone_encrypted, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (owner, form["full_name"], form["job_title"],
                     encrypt_field(encryption_key, form["email"], owner, "email"),
                     encrypt_field(encryption_key, form["phone"], owner, "phone"),
                     now())).lastrowid
                saved = conn.execute(
                    "SELECT * FROM cards WHERE id = ?", (card_id,)).fetchone()
                ledger.add_block(ledger_db, card_id, card_hash(saved))
            return redirect(url_for("show_card", card_id=card_id))
        return render_template("new_card.html")

    @app.get("/open-card")
    @login_required
    def open_card():
        """Go to a card by its number. show_card still checks who owns it."""
        number = request.args.get("number", type=int)
        if number is None or not 1 <= number <= 999999999:
            flash("Type a card number, such as 1.", "error")
            return redirect(url_for("cards"))
        return redirect(url_for("show_card", card_id=number))

    @app.get("/cards/<int:card_id>")
    @login_required
    def show_card(card_id):
        card = get_own_card(card_id)
        email, phone = decrypt(card, "email"), decrypt(card, "phone")
        proof = verify(card)
        checks = [
            ("Authentication", g.user is not None),
            ("Password hashing", g.user["password_hash"].startswith("$argon2id$")),
            ("AES encryption", email is not None and phone is not None),
            ("Record integrity", proof["verified"]),
            ("Access control", card["owner_id"] == g.user["id"]),
        ]
        return render_template("card.html", card=card, email=email, phone=phone,
                               proof=proof, checks=checks)

    # --- Encryption generator, for explaining AES-256-GCM --------------------

    @app.route("/encryption", methods=["GET", "POST"])
    @login_required
    def encryption_demo():
        """Encrypt any text with a random test key. Nothing here is saved."""
        if request.method == "GET":
            return render_template("encryption.html")  # blank until text is typed
        text = request.form.get("text", "").strip()
        if not 1 <= len(text) <= 200:
            flash("Type between 1 and 200 characters.", "error")
            return render_template("encryption.html")
        # Keep the same test key between clicks. It is never the app's real key.
        try:
            key = bytes.fromhex(request.form.get("test_key", ""))
        except ValueError:
            key = b""
        if len(key) != 32:
            key = os.urandom(32)
        # Show the last result only when the text is the same, so they can be compared.
        same_text = request.form.get("previous_text") == text
        previous = request.form.get("previous") if same_text else None

        owner = g.user["id"]
        stored = encrypt_field(key, text, owner, "demo")

        def try_to_decrypt(key, value):
            try:
                return decrypt_field(key, value, owner, "demo")
            except DecryptionError:
                return None

        attempts = [
            ("Correct key", try_to_decrypt(key, stored)),
            ("Wrong key", try_to_decrypt(os.urandom(32), stored)),
            ("Data changed", try_to_decrypt(key, flip_one_bit(stored))),
        ]
        return render_template(
            "encryption.html", text=text, test_key=key.hex(), stored=stored,
            previous=previous, attempts=attempts)

    # --- The same data as a JSON API -----------------------------------------

    @app.get("/api/cards/<int:card_id>")
    @login_required
    def api_card(card_id):
        card = get_own_card(card_id)
        return jsonify(id=card["id"], full_name=card["full_name"],
                       job_title=card["job_title"],
                       email=decrypt(card, "email"), phone=decrypt(card, "phone"))

    @app.get("/api/cards/<int:card_id>/verify")
    @login_required
    def api_verify(card_id):
        return jsonify(verify(get_own_card(card_id)))

    return app


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


if __name__ == "__main__":
    # 127.0.0.1 means only this computer can open the app.
    # Port 5050, because macOS often uses 5000 for AirPlay.
    create_app().run(host="127.0.0.1", port=5050)
