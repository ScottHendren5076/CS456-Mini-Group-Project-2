# Inventory Tracker — Team "The Gnomes"

CS456 Modern Cybersecurity (Colorado State University) · Mini Group Project 2 – Part 1 (blue team)

**Team members:** Odin Rhode · Caleb Gillis · Scott Hendren · Tyler Harvey

**Specification PDF:** [`docs/specifications.pdf`](docs/specifications.pdf)
**GitHub repo:** _(add your public repo link here)_

A small spreadsheet-style inventory tracker (items: name, SKU, quantity, location, price, notes, owner, public/private)
built to demonstrate **secure session management** linking authentication to authorization.

**Stack:** Python 3.9+ · Flask · SQLite (stdlib `sqlite3`) · werkzeug PBKDF2-SHA256 password hashing · waitress server.
No Docker, no OS-specific paths, no external database service.

## Quick start (one command)

Prerequisite: Python 3.9+ on your PATH. The script creates `venv/`, installs `requirements.txt`, creates and seeds
`data/inventory.db`, and starts the server.

| OS | Command |
|----|---------|
| macOS / Linux | `./setup.sh` (or `bash setup.sh`) |
| Windows (PowerShell) | `powershell -ExecutionPolicy Bypass -File .\setup.ps1` |
| Windows (cmd.exe) | `setup.bat` |

Then open **http://localhost:8000**. Stop with Ctrl+C. Re-running a setup script re-creates the DB with fresh seed data.
(Works on Apple Silicon: all dependencies are pure Python.)

Optional: `HOST=0.0.0.0 ./setup.sh` exposes the server on your LAN (default is loopback only); `PORT=9000` changes the port.

## Pre-seeded test accounts

| Username | Password | Role | Seeded items |
|----------|----------|------|--------------|
| `user1` | `User1Pass!23` | standard user | 2 public + 1 private (ids 1-3) |
| `user2` | `User2Pass!23` | standard user | 2 public + 1 private (ids 4-6) |
| `admin` | `AdminPass!23` | administrator | 1 public + 1 private (ids 7-8) |

Visitors (not logged in) see only public items (ids 1, 2, 4, 5, 7).

## Roles

| Actor | Can do |
|-------|--------|
| Unauthenticated visitor | Read **public** items only. Anything else → **403**. |
| Standard user | Read public items + own items (incl. own private); create / update / delete **only own** items. Others' items or admin routes → **403**. |
| Administrator | Read/write/delete **all** items; list users; view security log and active sessions. |

Protected operations (session-linked authorization): view a private item, create, update, delete an item, and the admin
operations (list users, security log, sessions).

## How each requirement is enforced

| # | Requirement | Where enforced |
|---|-------------|----------------|
| 1 | **Session creation & authentication.** Credentials verified; on success a new session id with ≥128 bits CSPRNG randomness is generated, state stored server-side, and validated on every request. | `app/auth.py` → `verify_credentials()` (PBKDF2 hash check, constant-ish time for unknown users) and `start_session()`; `app/sessions.py` → `create_session()` uses `secrets.token_urlsafe(32)` (256 bits); state in the SQLite `sessions` table (only the SHA-256 of the id is stored); `auth.load_session()` is a `before_request` hook that calls `sessions.validate_session()` on **every** request. Own opaque cookie `gnomes_sid` (`HttpOnly`, `SameSite=Strict`, `Secure` via `GNOMES_COOKIE_SECURE=1`); Flask's signed client-side `session` is never used. A new id is issued at every login and any presented old id is destroyed (no fixation). |
| 2 | **Expiration & logout.** 5 minutes of inactivity or logout invalidates the session; later use → **401**. | `app/sessions.py` → `validate_session()` compares `now - last_activity` with `INACTIVITY_SECONDS` (300), deletes the row if exceeded, otherwise slides `last_activity` forward. `destroy_session()` is called by `POST /logout` and `POST /api/logout` (`app/routes_web.py`, `app/routes_api.py`) for immediate server-side deletion. `auth.load_session()` aborts with 401 for unknown/expired tokens (clearing the cookie). |
| 3 | **Replay protection.** Client IP range (IPv4 /24, IPv6 /64) stored at login; a different range → 401, session invalidated, event logged immediately. | `app/ip_utils.py` → `client_ip_range()` (all loopback addresses map to one `loopback` range so `localhost` works over IPv4 or IPv6; IPv4-mapped IPv6 normalized). Range stored in `sessions.ip_range` by `create_session()`. `sessions.validate_session()` compares it on every request, deletes the session on mismatch; `auth.load_session()` returns 401 and calls `security_log.log_event('session_replay_ip_mismatch', …)`, which commits to the `security_events` table and appends to `logs/security.log` in the same request. `X-Forwarded-For` is deliberately **not** trusted. |
| 4 | **RBAC + ownership.** Server-side role and ownership checks on every protected request; violations → **403**. | `app/authz.py`: `login_required`, `admin_required`, `load_item_for_read()`, `load_item_for_write()`, `can_view_item()`, `can_modify_item()`; all call `deny()` (403 + `access_denied` event). Used by every item/admin route in `routes_api.py` and `routes_web.py`. Item queries are scoped in `items.list_items()`; the owner is never taken from client input. **CSRF** (`app/csrf.py`): per-session token required (header `X-CSRF-Token` or form field `csrf_token`) on all state-changing requests, double-submit cookie on the login form → 403 on failure. |

Notes on status codes: no/expired/invalid/replayed token → **401**. Authenticated-but-not-allowed **or** anonymous
attempting a protected operation → **403** (per Requirement 4: "unauthenticated visitors may access only public information").

Other hardening: parameterized SQL only, Jinja autoescaping, strict input validation, CSP / `X-Frame-Options` / `nosniff` /
`no-store` headers, security events for login success/failure, logout, expiry, replay, access denied, CSRF failure, item delete.

## JSON API (cookie + `X-CSRF-Token` header for writes)

| Method & path | Access |
|---------------|--------|
| `POST /api/login` `{"username","password"}` → sets cookie, returns `csrf_token` | anyone |
| `POST /api/logout` | logged in |
| `GET /api/me` | anyone |
| `GET /api/items[?q=…&scope=mine]` | anyone (visibility-filtered) |
| `POST /api/items` | logged in |
| `GET/PUT/PATCH/DELETE /api/items/<id>` | public: anyone reads; otherwise owner or admin |
| `GET /api/admin/users`, `/api/admin/security-log`, `/api/admin/sessions` | admin |

Web UI: `/`, `/login`, `/items/<id>`, `/items/new`, `/items/<id>/edit`, `/admin/users`, `/admin/security-log`.

## Running the automated tests

```
./setup.sh --test              # macOS/Linux (sets up venv + DB, runs pytest, does not start the server)
setup.bat test                 # Windows cmd
powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Test    # Windows PowerShell
```
or, with the venv already created: `venv/bin/python -m pytest -v` (Windows: `venv\Scripts\python -m pytest -v`).

Tests (`tests/`) use a temporary database and cover: opaque ≥128-bit cookie flags, id regeneration, 401 after logout,
401 after 5 min idle, sliding window, 401 + invalidation + log entry on IP-range change (IPv4 /24, IPv6 /64, loopback),
403 on cross-user read/update/delete, anonymous 403, admin access, CSRF, validation and XSS escaping.

## Demo: 5-minute timeout

1. Log in as `user1` at http://localhost:8000/login.
2. Wait 5 minutes without clicking anything, then reload `/` or open `/items/new` → **401 Unauthorized** page.
   (Each click within the 5 minutes resets the timer.)
3. Faster: start with `GNOMES_INACTIVITY_SECONDS=20 python run.py` (inside the venv) and wait 20 s.
4. Logout check with curl:
   ```
   curl -s -c jar -H 'Content-Type: application/json' -d '{"username":"user1","password":"User1Pass!23"}' http://localhost:8000/api/login
   # copy csrf_token from the output
   curl -s -b jar -X POST -H 'X-CSRF-Token: <csrf_token>' http://localhost:8000/api/logout
   # replay the old cookie (jar was not updated by the logout call because only -b was used):
   curl -s -o /dev/null -w '%{http_code}\n' -b jar http://localhost:8000/api/items      # -> 401
   ```

## Demo: IP-range check

The IP range is taken from the TCP peer address, so a real replay needs a second address. Two ways:

**A. Real network addresses (no special flags).** Start the server with `HOST=0.0.0.0 ./setup.sh`. Log in at
`http://localhost:8000` (range = `loopback`), then request a page using your machine's LAN address
(e.g. `http://192.168.1.20:8000/`) with the same cookie, or from a second device on a different /24 → **401**, the
session is destroyed and a `session_replay_ip_mismatch` event appears at `/admin/security-log` and `logs/security.log`.

**B. Demo header (single machine, off by default).** Start with `GNOMES_ALLOW_DEMO_IP_HEADER=1` (e.g.
`GNOMES_ALLOW_DEMO_IP_HEADER=1 venv/bin/python run.py`), which lets `X-Demo-Client-IP` override the peer address:
```
curl -s -c jar -H 'Content-Type: application/json' -d '{"username":"user1","password":"User1Pass!23"}' http://localhost:8000/api/login
curl -s -o /dev/null -w '%{http_code}\n' -b jar http://localhost:8000/api/items                                         # 200
curl -s -o /dev/null -w '%{http_code}\n' -b jar -H 'X-Demo-Client-IP: 203.0.113.9' http://localhost:8000/api/items      # 401, session killed + logged
curl -s -o /dev/null -w '%{http_code}\n' -b jar http://localhost:8000/api/items                                         # 401 (session is gone)
```
Then log in as `admin` and open http://localhost:8000/admin/security-log (or `tail logs/security.log`).
Never enable the demo header in a real deployment.

## Demo: authorization (403)

```
# log in as user2 (save cookie + csrf), then:
curl -s -o /dev/null -w '%{http_code}\n' -b jar http://localhost:8000/api/items/3      # user1's private item -> 403
curl -s -o /dev/null -w '%{http_code}\n' -b jar -X DELETE -H 'X-CSRF-Token: <csrf>' http://localhost:8000/api/items/1   # -> 403
curl -s -o /dev/null -w '%{http_code}\n' -b jar http://localhost:8000/api/admin/users  # -> 403
```
Logged in as `admin`, the same requests succeed.

## Project layout

```
app/            Flask app: auth.py, sessions.py, authz.py, csrf.py, ip_utils.py, security_log.py,
                items.py, routes_api.py, routes_web.py, seed.py, schema.sql, templates/, static/
tests/          pytest suite
docs/           specifications.pdf
run.py          starts waitress on http://localhost:8000
setup.sh / setup.ps1 / setup.bat   one-command setup per OS
data/ logs/     runtime DB and logs/security.log (created at setup; not committed)
```

## Configuration (environment variables)

`PORT` (8000) · `HOST` (loopback) · `GNOMES_DB` · `GNOMES_SECURITY_LOG` · `GNOMES_INACTIVITY_SECONDS` (300) ·
`GNOMES_COOKIE_SECURE` (0; set 1 behind HTTPS) · `GNOMES_ALLOW_DEMO_IP_HEADER` (0, demo only).

## Known limitations

* Served over plain HTTP on localhost (Secure cookie flag off by default); put it behind TLS and set `GNOMES_COOKIE_SECURE=1` for real use.
* No login rate-limiting / account lockout and no password-change UI (out of scope for Part 1).
* Behind a reverse proxy, all clients would share the proxy's address; this app intentionally ignores `X-Forwarded-For`.
* Test credentials are for demonstration only.
