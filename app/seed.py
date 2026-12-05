"""Create the database and seed demo accounts/items.  Usage: python -m app.seed [--reset]"""
import sys
import time
from pathlib import Path

from werkzeug.security import generate_password_hash

from .auth import PASSWORD_METHOD
from .config import load_config
from .db import connect, init_schema

USERS = [
    ("user1", "User1Pass!23", "user"),
    ("user2", "User2Pass!23", "user"),
    ("admin", "AdminPass!23", "admin"),
]

# (owner, name, sku, qty, location, price, notes, public)
ITEMS = [
    ("user1", "USB-C Cable 1m", "U1-CBL-001", 120, "Shelf A1", 4.99, "Bulk reorder at 20", 1),
    ("user1", "Wireless Mouse", "U1-MSE-002", 35, "Shelf A2", 14.50, "", 1),
    ("user1", "Prototype Dev Board (PRIVATE)", "U1-DEV-900", 4, "Locked cabinet", 89.00, "user1's private item", 0),
    ("user2", "Mechanical Keyboard", "U2-KBD-001", 18, "Shelf B1", 59.99, "", 1),
    ("user2", "27in Monitor", "U2-MON-002", 7, "Warehouse 2", 189.00, "", 1),
    ("user2", "Supplier Price List (PRIVATE)", "U2-DOC-777", 1, "Office", 0.00, "user2's private item", 0),
    ("admin", "Rack Server 1U", "AD-SRV-001", 3, "Server room", 1299.00, "", 1),
    ("admin", "Admin Spare Keys (PRIVATE)", "AD-KEY-000", 6, "Safe", 0.00, "admin's private item", 0),
]


def seed(db_path, reset=False):
    path = Path(db_path)
    if reset:
        for suffix in ("", "-wal", "-shm", "-journal"):
            p = Path(str(path) + suffix)
            if p.exists():
                p.unlink()
    conn = connect(path)
    init_schema(conn)
    now = time.time()
    ids = {}
    for username, pw, role in USERS:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, generate_password_hash(pw, method=PASSWORD_METHOD), role, now))
            ids[username] = cur.lastrowid
        else:
            ids[username] = row["id"]
    if conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        for owner, name, sku, qty, loc, price, notes, pub in ITEMS:
            conn.execute(
                "INSERT INTO items (name, sku, quantity, location, price_cents, notes, owner_id, is_public, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, sku, qty, loc, round(price * 100), notes, ids[owner], pub, now, now))
    conn.commit()
    conn.close()


if __name__ == "__main__":
    cfg = load_config()
    seed(cfg["DATABASE"], reset="--reset" in sys.argv)
    print(f"Database ready at {cfg['DATABASE']} (users: user1, user2, admin)")
