"""Demo helper: act like an attacker who edits the database file directly.

  python tamper.py 1          change the job title of card 1
  python tamper.py 1 --undo   put the original job title back
"""
import argparse
import json
import os
import sqlite3
import sys

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance")
FAKE_TITLE = "Chief Executive Officer"


def tamper(card_id, undo=False, data_dir=DATA):
    db = os.path.join(data_dir, "cards.db")
    if not os.path.exists(db):
        sys.exit("There is no database yet. Start the app and create a card first.")
    backup = os.path.join(data_dir, "tamper_backup_{}.json".format(card_id))
    conn = sqlite3.connect(db)
    try:
        row = conn.execute("SELECT job_title FROM cards WHERE id = ?", (card_id,)).fetchone()
        if row is None:
            sys.exit("There is no card {}.".format(card_id))
        if undo:
            if not os.path.exists(backup):
                sys.exit("Card {} has not been changed by this script.".format(card_id))
            with open(backup) as f:
                title = json.load(f)
        else:
            if os.path.exists(backup):
                sys.exit("Card {} is already changed. Use --undo first.".format(card_id))
            title = FAKE_TITLE
            with open(backup, "w") as f:
                json.dump(row[0], f)
        with conn:
            conn.execute("UPDATE cards SET job_title = ? WHERE id = ?", (title, card_id))
        if undo:
            os.remove(backup)
    finally:
        conn.close()
    print("Card {}: job title changed from '{}' to '{}'.".format(card_id, row[0], title))
    print("Reload the card in the browser to see the integrity check.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("card_id", type=int)
    parser.add_argument("--undo", action="store_true")
    args = parser.parse_args()
    tamper(args.card_id, args.undo)
