import shutil
import sqlite3
import time

import pytest

from app import create_app
from app.seed import seed

PASSWORDS = {"user1": "User1Pass!23", "user2": "User2Pass!23", "admin": "AdminPass!23"}
HOME_IP = {"REMOTE_ADDR": "198.51.100.10"}      # 198.51.100.0/24
SAME_RANGE_IP = {"REMOTE_ADDR": "198.51.100.77"}  # same /24 -> allowed
OTHER_IP = {"REMOTE_ADDR": "203.0.113.5"}       # different /24 -> replay


@pytest.fixture(scope="session")
def seeded_db(tmp_path_factory):
    path = tmp_path_factory.mktemp("seed") / "template.db"
    seed(path)  # password hashing is slow by design, so seed once and copy per test
    return path


@pytest.fixture()
def app(tmp_path, seeded_db):
    db = tmp_path / "test.db"
    shutil.copy(seeded_db, db)
    return create_app({
        "DATABASE": str(db),
        "SECURITY_LOG_FILE": str(tmp_path / "security.log"),
        "TESTING": True,
    })


@pytest.fixture()
def client(app):
    return app.test_client()


class Api:
    """Tiny helper around the Flask test client that logs in via the JSON API."""

    def __init__(self, app, env=None):
        self.app = app
        self.client = app.test_client()
        self.env = env or HOME_IP
        self.csrf = None

    def login(self, username):
        r = self.client.post("/api/login", json={"username": username, "password": PASSWORDS[username]},
                             environ_overrides=self.env)
        assert r.status_code == 200, r.get_data(as_text=True)
        self.csrf = r.get_json()["csrf_token"]
        return r

    def request(self, method, path, env=None, csrf=True, **kw):
        headers = kw.pop("headers", {})
        if csrf and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        return self.client.open(path, method=method, headers=headers, environ_overrides=env or self.env, **kw)

    def get(self, path, **kw): return self.request("GET", path, **kw)
    def post(self, path, **kw): return self.request("POST", path, **kw)
    def put(self, path, **kw): return self.request("PUT", path, **kw)
    def delete(self, path, **kw): return self.request("DELETE", path, **kw)

    @property
    def sid(self):
        c = self.client.get_cookie("gnomes_sid")
        return c.value if c else None


@pytest.fixture()
def make_api(app):
    def factory(username=None, env=None):
        a = Api(app, env)
        if username:
            a.login(username)
        return a
    return factory


@pytest.fixture()
def db_query(app):
    def q(sql, args=()):
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()
    return q


@pytest.fixture()
def db_exec(app):
    def e(sql, args=()):
        conn = sqlite3.connect(app.config["DATABASE"])
        try:
            conn.execute(sql, args)
            conn.commit()
        finally:
            conn.close()
    return e


def item_id_for(db_query, owner, public):
    rows = db_query(
        "SELECT i.id FROM items i JOIN users u ON u.id = i.owner_id WHERE u.username = ? AND i.is_public = ?",
        (owner, 1 if public else 0))
    return rows[0]["id"]


@pytest.fixture()
def item_id(db_query):
    return lambda owner, public: item_id_for(db_query, owner, public)
