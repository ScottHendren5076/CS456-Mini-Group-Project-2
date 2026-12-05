"""Inventory item data access and input validation (parameterized SQL only)."""
import time
from decimal import Decimal, InvalidOperation

from .db import get_db

ITEM_SELECT = (
    "SELECT i.*, u.username AS owner FROM items i JOIN users u ON u.id = i.owner_id"
)


def to_dict(row):
    return {
        "id": row["id"], "name": row["name"], "sku": row["sku"], "quantity": row["quantity"],
        "location": row["location"], "price": f"{row['price_cents'] / 100:.2f}", "notes": row["notes"],
        "owner": row["owner"], "owner_id": row["owner_id"], "is_public": bool(row["is_public"]),
        "created_at": row["created_at"], "updated_at": row["updated_at"],
    }


def _truthy(v):
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def validate(data, partial=False):
    """Return (clean, errors). owner/id are never accepted from the client (no mass assignment)."""
    clean, errors = {}, {}

    def text(field, maxlen, required=False):
        if field not in data:
            if required and not partial:
                errors[field] = "Required."
            return
        v = data[field]
        if v is None:
            v = ""
        if not isinstance(v, str):
            errors[field] = "Must be text."
            return
        v = v.strip()
        if required and not v:
            errors[field] = "Required."
        elif len(v) > maxlen:
            errors[field] = f"At most {maxlen} characters."
        else:
            clean[field] = v

    text("name", 120, required=True)
    text("sku", 64, required=True)
    text("location", 120)
    text("notes", 2000)

    if "quantity" in data:
        try:
            q = data["quantity"]
            if isinstance(q, bool) or (isinstance(q, float) and not q.is_integer()):
                raise ValueError
            q = int(str(q).strip()) if not isinstance(q, int) else q
            if not 0 <= q <= 1_000_000_000:
                raise ValueError
            clean["quantity"] = q
        except (ValueError, TypeError):
            errors["quantity"] = "Must be a whole number between 0 and 1,000,000,000."
    elif not partial:
        errors["quantity"] = "Required."

    if "price" in data:
        try:
            p = data["price"]
            if isinstance(p, bool):
                raise InvalidOperation
            d = Decimal(str(p).strip().lstrip("$"))
            if not d.is_finite() or d < 0 or d > Decimal("1000000000"):
                raise InvalidOperation
            clean["price_cents"] = int((d * 100).to_integral_value())
        except (InvalidOperation, ValueError):
            errors["price"] = "Must be a non-negative amount, e.g. 12.50."
    elif not partial:
        errors["price"] = "Required."

    if "is_public" in data:
        clean["is_public"] = 1 if _truthy(data["is_public"]) else 0
    elif not partial:
        clean["is_public"] = 0
    return clean, errors


def list_items(user, q=None, scope=None):
    """Rows visible to `user` (None = anonymous). scope='mine' limits to own items."""
    sql, args = ITEM_SELECT, []
    where = []
    if user is None:
        where.append("i.is_public = 1")
    elif user["role"] != "admin":
        if scope == "mine":
            where.append("i.owner_id = ?")
            args.append(user["id"])
        else:
            where.append("(i.is_public = 1 OR i.owner_id = ?)")
            args.append(user["id"])
    elif scope == "mine":
        where.append("i.owner_id = ?")
        args.append(user["id"])
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(i.name LIKE ? ESCAPE '\\' OR i.sku LIKE ? ESCAPE '\\' OR i.location LIKE ? ESCAPE '\\')")
        args += [like, like, like]
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY i.id"
    return get_db().execute(sql, args).fetchall()


def create_item(owner_id, clean):
    db = get_db()
    now = time.time()
    cur = db.execute(
        "INSERT INTO items (name, sku, quantity, location, price_cents, notes, owner_id, is_public, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (clean["name"], clean["sku"], clean["quantity"], clean.get("location", ""), clean["price_cents"],
         clean.get("notes", ""), owner_id, clean["is_public"], now, now),
    )
    db.commit()
    return cur.lastrowid


def update_item(item_id, clean):
    if not clean:
        return
    allowed = ("name", "sku", "quantity", "location", "price_cents", "notes", "is_public")
    cols = [c for c in clean if c in allowed]
    sets = ", ".join(f"{c} = ?" for c in cols)  # column names come from the fixed whitelist above
    args = [clean[c] for c in cols] + [time.time(), item_id]
    db = get_db()
    db.execute(f"UPDATE items SET {sets}, updated_at = ? WHERE id = ?", args)
    db.commit()


def delete_item(item_id):
    db = get_db()
    db.execute("DELETE FROM items WHERE id = ?", (item_id,))
    db.commit()
