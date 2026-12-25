"""A small, deliberately broken API on localhost, for the demo and the tests."""

from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "alice": {"id": 1001, "email": "alice@lab.test", "role": "user"},
    "bob": {"id": 1002, "email": "bob@lab.test", "role": "user"},
    "admin": {"id": 1, "email": "root@lab.test", "role": "admin"},
}
OWNERS = {"501": "alice", "502": "bob"}

# What each user's browser asks for during the capture.
BROWSING = {
    "alice": ["/api/me", "/api/products", "/api/announcements", "/api/orders/501", "/api/invoices/501",
              "/api/messages/501", "/api/exports/501", "/api/notes/501", "/logout"],
    "bob": ["/api/me", "/api/products", "/api/announcements", "/api/orders/502", "/api/invoices/502"],
    "admin": ["/api/me", "/api/admin/users", "/api/admin/stats", "/api/admin/audit"],
}


def token(name: str) -> str:
    """Shaped like a JWT, signed by nobody."""
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    return f"{part({'alg': 'none'})}.{part({'sub': USERS[name]['id'], 'email': USERS[name]['email']})}.lab"


def answer(path: str, user: str | None) -> tuple[int, object]:
    if path == "/api/products":
        return 200, [{"sku": "ankh", "price": 12}, {"sku": "scarab", "price": 30}]
    section, _, item = path.removeprefix("/api/").partition("/")
    owner = OWNERS.get(item)
    if section == "exports" and owner:  # BUG: no login needed
        return 200, {"export": item, "email": USERS[owner]["email"], "rows": 42}
    if user is None:
        return 401, {"error": "login required"}
    if path == "/api/me":
        return 200, {"name": user, **USERS[user]}
    if path == "/api/announcements":
        return 200, [{"title": "Maintenance on Sunday", "by": "ops"}]
    if section == "orders" and owner:  # BUG: any user can read any order
        return 200, {"order": item, "total": 99, "ship_to": {"email": USERS[owner]["email"]}}
    if section == "notes" and owner:  # BUG: same, but nothing in it names the owner
        return 200, {"note": item, "text": "call the supplier", "pinned": True}
    if section == "invoices" and owner:
        return (200, {"invoice": item, "email": USERS[owner]["email"]}) if owner == user else (403, {})
    if section == "messages" and owner:  # refuses properly, but with a 200
        return 200, ({"from": "ops", "to": USERS[owner]["email"]} if owner == user else {"error": "denied"})
    if path == "/api/admin/users":  # BUG: checks the login, not the role
        return 200, list(USERS.values())
    if path == "/api/admin/stats":  # BUG: same
        return 200, {"revenue": 120934, "signups": 58, "churn": 0.03}
    if path == "/api/admin/audit" and USERS[user]["role"] == "admin":
        return 200, [{"event": "login", "by": "root@lab.test"}]
    return 403, {"error": "forbidden"}


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        sent = self.headers.get("Authorization", "").removeprefix("Bearer ")
        user = next((n for n in USERS if token(n) == sent and n not in self.server.expired), None)
        self.server.log.append((self.command, self.path, user))
        status, data = answer(self.path, user)
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Lab:
    """Use as a context manager. Listens on 127.0.0.1 only."""

    def __enter__(self) -> Lab:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.log, self.server.expired = [], set()
        self.host = f"127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()

    def har(self, name: str) -> dict:
        """Browse as one user and record it the way browser dev tools would."""
        entries = []
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for path in BROWSING[name]:
            url, auth = f"http://{self.host}{path}", f"Bearer {token(name)}"
            request = urllib.request.Request(url, headers={"Authorization": auth})
            try:
                with opener.open(request, timeout=5) as reply:
                    status, text = reply.status, reply.read().decode()
            except urllib.error.HTTPError as exc:
                with exc:
                    status, text = exc.code, exc.read().decode()
            entries.append({
                "request": {"method": "GET", "url": url,
                            "headers": [{"name": "Authorization", "value": auth}]},
                "response": {"status": status, "content": {"mimeType": "application/json", "text": text}},
            })
        return {"log": {"version": "1.2", "creator": {"name": "ammit-lab", "version": "1"}, "entries": entries}}
