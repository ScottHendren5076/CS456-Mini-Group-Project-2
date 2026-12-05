"""Requirements 1-3: session creation, expiry/logout (401), IP replay protection."""
import re
import time

from conftest import HOME_IP, OTHER_IP, SAME_RANGE_IP


def test_login_sets_opaque_httponly_strict_cookie_and_server_side_session(make_api, db_query):
    a = make_api()
    r = a.client.post("/api/login", json={"username": "user1", "password": "User1Pass!23"}, environ_overrides=HOME_IP)
    assert r.status_code == 200
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    sid = a.sid
    assert len(sid) >= 43                      # token_urlsafe(32) -> 256 bits
    assert re.fullmatch(r"[A-Za-z0-9_-]+", sid)
    rows = db_query("SELECT * FROM sessions")
    assert len(rows) == 1 and rows[0]["ip_range"] == "198.51.100.0/24"
    assert sid not in rows[0]["session_hash"]  # only the hash is stored


def test_bad_credentials_rejected(make_api):
    a = make_api()
    r = a.client.post("/api/login", json={"username": "user1", "password": "wrong"})
    assert r.status_code == 401


def test_session_id_regenerated_on_login(make_api, db_query):
    a = make_api("user1")
    first = a.sid
    a.login("user1")
    assert a.sid != first
    assert len(db_query("SELECT * FROM sessions")) == 1   # old one destroyed
    assert a.get("/api/me").get_json()["authenticated"] is True


def test_attacker_chosen_cookie_is_not_adopted(make_api):
    a = make_api()
    a.client.set_cookie("gnomes_sid", "attacker-chosen-value")
    r = a.client.post("/api/login", json={"username": "user1", "password": "User1Pass!23"})
    assert r.status_code == 200 and a.sid != "attacker-chosen-value"


def test_unknown_token_gets_401(make_api):
    a = make_api()
    a.client.set_cookie("gnomes_sid", "not-a-real-session")
    assert a.get("/api/items").status_code == 401
    a.client.set_cookie("gnomes_sid", "not-a-real-session")
    assert a.get("/").status_code == 401


def test_logout_invalidates_token_immediately(make_api, db_query):
    a = make_api("user1")
    old = a.sid
    assert a.post("/api/logout").status_code == 200
    assert db_query("SELECT * FROM sessions") == []
    a.client.set_cookie("gnomes_sid", old)             # attacker/old client replays the token
    assert a.get("/api/items").status_code == 401
    a.client.set_cookie("gnomes_sid", old)
    assert a.get("/api/me").status_code == 401


def test_expires_after_5_minutes_inactivity_401(make_api, db_exec, db_query):
    a = make_api("user1")
    sid = a.sid
    assert a.get("/api/items").status_code == 200
    db_exec("UPDATE sessions SET last_activity = ?", (time.time() - 301,))
    r = a.get("/api/items")
    assert r.status_code == 401
    assert db_query("SELECT * FROM sessions") == []
    assert any(e["event_type"] == "session_expired" for e in db_query("SELECT * FROM security_events"))
    a.client.set_cookie("gnomes_sid", sid)
    assert a.get("/api/items").status_code == 401       # replaying the dead token again is still 401


def test_activity_slides_the_window(make_api, db_exec):
    a = make_api("user1")
    db_exec("UPDATE sessions SET last_activity = ?", (time.time() - 290,))
    assert a.get("/api/me").status_code == 200           # refreshes last_activity
    db_exec("UPDATE sessions SET created_at = created_at - 1000")
    assert a.get("/api/me").status_code == 200


def test_just_under_timeout_still_valid(make_api, db_exec):
    a = make_api("user1")
    db_exec("UPDATE sessions SET last_activity = ?", (time.time() - 290,))
    assert a.get("/api/items").status_code == 200


def test_ip_range_change_401_invalidates_and_logs(make_api, db_query):
    a = make_api("user1")
    sid = a.sid
    r = a.get("/api/items", env=OTHER_IP)                # replayed from a different /24
    assert r.status_code == 401
    assert db_query("SELECT * FROM sessions") == []      # invalidated
    ev = [e for e in db_query("SELECT * FROM security_events") if e["event_type"] == "session_replay_ip_mismatch"]
    assert len(ev) == 1 and ev[0]["username"] == "user1" and ev[0]["ip_address"] == "203.0.113.5"
    assert "198.51.100.0/24" in ev[0]["details"] and "203.0.113.0/24" in ev[0]["details"]
    # the legitimate client is now logged out too
    a.client.set_cookie("gnomes_sid", sid)
    assert a.get("/api/items", env=HOME_IP).status_code == 401


def test_ip_event_written_to_log_file(make_api, app):
    a = make_api("user1")
    a.get("/api/items", env=OTHER_IP)
    import logging
    for h in logging.getLogger("gnomes.security").handlers:
        h.flush()
    text = open(app.config["SECURITY_LOG_FILE"], encoding="utf-8").read()
    assert "event=session_replay_ip_mismatch" in text


def test_same_ip_range_is_allowed(make_api):
    a = make_api("user1")
    assert a.get("/api/items", env=SAME_RANGE_IP).status_code == 200


def test_ipv6_64_range_and_loopback_consistency(make_api):
    a = make_api("user1", env={"REMOTE_ADDR": "2001:db8:1:2::1"})
    assert a.get("/api/me", env={"REMOTE_ADDR": "2001:db8:1:2:ffff::9"}).status_code == 200
    assert a.get("/api/me", env={"REMOTE_ADDR": "2001:db8:1:3::1"}).status_code == 401
    b = make_api("user2", env={"REMOTE_ADDR": "127.0.0.1"})
    assert b.get("/api/me", env={"REMOTE_ADDR": "::1"}).status_code == 200


def test_x_forwarded_for_not_trusted(make_api):
    a = make_api("user1")
    r = a.get("/api/items", env=OTHER_IP, headers={"X-Forwarded-For": "198.51.100.10"})
    assert r.status_code == 401
