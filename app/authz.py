"""Authorization module (Requirement 4): role + ownership checks, enforced server-side.

Anonymous -> only public items. Standard user -> read public + own, modify/delete only own.
Admin -> read/write everything + admin operations. Violations -> HTTP 403.
"""
from functools import wraps

from flask import abort, g, request

from .db import get_db
from .security_log import log_event


def deny(reason):
    u = g.user or {}
    log_event("access_denied", user_id=u.get("id"), username=u.get("username"), ip=request.remote_addr,
              details=f"{request.method} {request.path}: {reason}")
    abort(403, description=reason)


def is_admin(user):
    return bool(user) and user["role"] == "admin"


def can_view_item(user, item):
    return bool(item["is_public"]) or (user is not None and (is_admin(user) or item["owner_id"] == user["id"]))


def can_modify_item(user, item):
    return user is not None and (is_admin(user) or item["owner_id"] == user["id"])


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if g.user is None:
            deny("Authentication required.")
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if g.user is None:
            deny("Authentication required.")
        if not is_admin(g.user):
            deny("Administrator role required.")
        return view(*a, **kw)
    return wrapper


def _fetch(item_id):
    row = get_db().execute(
        "SELECT i.*, u.username AS owner FROM items i JOIN users u ON u.id = i.owner_id WHERE i.id = ?",
        (item_id,),
    ).fetchone()
    if row is None:
        abort(404, description="Item not found.")
    return row


def load_item_for_read(item_id):
    item = _fetch(item_id)
    if not can_view_item(g.user, item):
        deny("You may not view this private item.")
    return item


def load_item_for_write(item_id):
    """Used by update and delete: ownership (or admin) required."""
    if g.user is None:
        deny("Authentication required.")
    item = _fetch(item_id)
    if not can_modify_item(g.user, item):
        deny("You may only modify your own items.")
    return item
