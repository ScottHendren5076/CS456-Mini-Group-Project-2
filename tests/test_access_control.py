"""Requirement 4: RBAC + ownership (403), CSRF, admin operations."""
from conftest import OTHER_IP


def test_anonymous_sees_only_public_items(make_api):
    a = make_api()
    r = a.get("/api/items")
    assert r.status_code == 200
    data = r.get_json()
    assert data and all(i["is_public"] for i in data)
    assert "PRIVATE" not in r.get_data(as_text=True)


def test_anonymous_cannot_read_private_or_write(make_api, item_id):
    a = make_api()
    priv = item_id("user1", False)
    assert a.get(f"/api/items/{priv}").status_code == 403
    assert a.post("/api/items", json={"name": "x", "sku": "x", "quantity": 1, "price": 1}).status_code == 403
    pub = item_id("user1", True)
    assert a.put(f"/api/items/{pub}", json={"name": "hax"}).status_code == 403
    assert a.delete(f"/api/items/{pub}").status_code == 403
    assert a.get("/api/admin/users").status_code == 403
    assert a.client.get("/admin/security-log").status_code == 403
    assert a.client.get("/items/new").status_code == 403


def test_user_crud_on_own_items(make_api):
    a = make_api("user1")
    r = a.post("/api/items", json={"name": "Widget", "sku": "W-1", "quantity": 5, "price": "2.50", "is_public": False})
    assert r.status_code == 201
    item = r.get_json()
    assert item["owner"] == "user1" and item["price"] == "2.50" and item["is_public"] is False
    assert a.get(f"/api/items/{item['id']}").status_code == 200
    r = a.put(f"/api/items/{item['id']}", json={"quantity": 9})
    assert r.status_code == 200 and r.get_json()["quantity"] == 9
    assert a.delete(f"/api/items/{item['id']}").status_code == 200
    assert a.get(f"/api/items/{item['id']}").status_code == 404


def test_user_cannot_set_owner_via_mass_assignment(make_api):
    a = make_api("user1")
    r = a.post("/api/items", json={"name": "W", "sku": "W", "quantity": 1, "price": 1, "owner_id": 3, "owner": "admin"})
    assert r.get_json()["owner"] == "user1"


def test_cross_user_access_is_403(make_api, item_id, db_query):
    u2 = make_api("user2")
    priv1, pub1 = item_id("user1", False), item_id("user1", True)
    assert u2.get(f"/api/items/{priv1}").status_code == 403         # others' private item
    assert u2.get(f"/api/items/{pub1}").status_code == 200          # others' public item: read ok
    assert u2.put(f"/api/items/{pub1}", json={"quantity": 0}).status_code == 403
    assert u2.put(f"/api/items/{priv1}", json={"quantity": 0}).status_code == 403
    assert u2.delete(f"/api/items/{pub1}").status_code == 403
    assert u2.delete(f"/api/items/{priv1}").status_code == 403
    assert db_query("SELECT quantity FROM items WHERE id = ?", (pub1,))[0]["quantity"] != 0
    assert db_query("SELECT 1 FROM items WHERE id = ?", (priv1,))
    ids = [i["id"] for i in u2.get("/api/items").get_json()]
    assert priv1 not in ids and pub1 in ids


def test_cross_user_access_is_403_in_html_ui(make_api, item_id):
    u2 = make_api("user2")
    priv1 = item_id("user1", False)
    assert u2.get(f"/items/{priv1}").status_code == 403
    assert u2.get(f"/items/{priv1}/edit").status_code == 403


def test_user_cannot_use_admin_routes(make_api):
    u = make_api("user1")
    for path in ("/api/admin/users", "/api/admin/security-log", "/api/admin/sessions", "/admin/users", "/admin/security-log"):
        assert u.get(path).status_code == 403, path


def test_access_denied_is_logged(make_api, item_id, db_query):
    make_api("user2").get(f"/api/items/{item_id('user1', False)}")
    assert any(e["event_type"] == "access_denied" and e["username"] == "user2" for e in db_query("SELECT * FROM security_events"))


def test_admin_can_read_write_delete_everything(make_api, item_id):
    ad = make_api("admin")
    priv1, pub2 = item_id("user1", False), item_id("user2", True)
    assert ad.get(f"/api/items/{priv1}").status_code == 200
    assert len(ad.get("/api/items").get_json()) == 8
    assert ad.put(f"/api/items/{pub2}", json={"quantity": 77}).get_json()["quantity"] == 77
    assert ad.delete(f"/api/items/{priv1}").status_code == 200
    assert ad.get(f"/api/items/{priv1}").status_code == 404


def test_admin_operations(make_api):
    ad = make_api("admin")
    users = ad.get("/api/admin/users").get_json()
    assert {u["username"] for u in users} == {"user1", "user2", "admin"}
    assert "password_hash" not in str(users)
    make_api("user1").get("/api/admin/users")  # generates an access_denied event
    log = ad.get("/api/admin/security-log").get_json()
    assert any(e["event_type"] == "access_denied" for e in log)
    assert ad.get("/admin/users").status_code == 200
    assert ad.get("/admin/security-log").status_code == 200


def test_admin_session_is_also_ip_bound(make_api):
    ad = make_api("admin")
    assert ad.get("/api/admin/users", env=OTHER_IP).status_code == 401


def test_csrf_required_for_state_changing_requests(make_api, item_id):
    a = make_api("user1")
    pub1 = item_id("user1", True)
    assert a.delete(f"/api/items/{pub1}", csrf=False).status_code == 403
    assert a.post("/api/items", csrf=False, json={"name": "x", "sku": "x", "quantity": 1, "price": 1}).status_code == 403
    assert a.post("/api/logout", csrf=False).status_code == 403
    assert a.delete(f"/api/items/{pub1}", csrf=False, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert a.delete(f"/api/items/{pub1}").status_code == 200


def test_csrf_on_html_forms_and_login(client):
    # login form without CSRF token is rejected
    assert client.post("/login", data={"username": "user1", "password": "User1Pass!23"}).status_code == 403
    page = client.get("/login").get_data(as_text=True)
    import re
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    r = client.post("/login", data={"username": "user1", "password": "User1Pass!23", "csrf_token": token})
    assert r.status_code == 302 and "gnomes_sid" in r.headers.get("Set-Cookie", "")
    # authenticated form post without CSRF token -> 403
    assert client.post("/logout").status_code == 403
    home = client.get("/").get_data(as_text=True)
    sess_token = re.search(r'name="csrf_token" value="([^"]+)"', home).group(1)
    assert client.post("/logout", data={"csrf_token": sess_token}).status_code == 302
    assert client.get("/").status_code == 200  # cookie cleared -> anonymous again


def test_input_validation(make_api):
    a = make_api("user1")
    r = a.post("/api/items", json={"name": "", "sku": "s", "quantity": -1, "price": "abc"})
    assert r.status_code == 400
    assert set(r.get_json()["errors"]) == {"name", "quantity", "price"}


def test_xss_is_escaped_in_html(make_api):
    a = make_api("user1")
    a.post("/api/items", json={"name": "<script>alert(1)</script>", "sku": "X", "quantity": 1, "price": 1, "is_public": True})
    html = a.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
