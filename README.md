# Secure Digital Card

A small local web app: register, log in, and create digital cards. Email and
phone are encrypted in the database, and a simulated blockchain detects changes.
Use dummy data only.

## Run it on a Mac

1. Open Terminal, type `cd ` (with a space), drag this folder into the window
   and press Return.
2. Check Python with `python3 --version`. You need 3.9 or newer. If it is
   missing, install it from https://www.python.org/downloads/
3. Start the app with `sh start.sh`. The first start needs internet to download
   the libraries.
4. The app opens in your browser. If it does not, open http://127.0.0.1:5050

Press Control+C in Terminal to stop. Your data stays in the `instance` folder.

## Demo commands

Leave the app running, open a second Terminal window and `cd` to this folder.

    .venv/bin/python inspect_db.py        # see what is really stored
    .venv/bin/python tamper.py 1          # change card 1 behind the app's back
    .venv/bin/python tamper.py 1 --undo   # put it back
    .venv/bin/python -m pytest -v         # run all tests

To log in as two users at once, use a private browser window for the second one.

To start again with no data, stop the app and delete the `instance` folder.
This also deletes the encryption key, so the old data cannot be recovered.

## Files

- `app.py`: pages, login, access control and the JSON API
- `security.py`: password hashing, encryption and record hashing
- `database.py`: the main database
- `ledger.py`: the simulated blockchain
- `templates/encryption.html`: the encryption generator, which uses random test keys
- `inspect_db.py`, `tamper.py`: demo helpers
- `tests/test_scenarios.py`: one test per demo scenario, plus extra checks

## API

- `GET /api/cards/1`: the decrypted card, for its owner only
- `GET /api/cards/1/verify`: the integrity check
