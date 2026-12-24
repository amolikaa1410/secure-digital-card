"""Print what is really stored on disk, without using the app or the key."""
import os
import sqlite3

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance")


def show(file, table):
    print("\n=== {} : {} ===".format(file, table))
    path = os.path.join(DATA, file)
    if not os.path.exists(path):
        print("(not created yet, start the app first)")
        return
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM " + table).fetchall()
    conn.close()
    if not rows:
        print("(empty)")
    for row in rows:
        for column in row.keys():
            print("{:>16}: {}".format(column, row[column]))
        print()


if __name__ == "__main__":
    show("cards.db", "users")
    show("cards.db", "cards")
    show("ledger.db", "blocks")
