"""End to end against the bundled lab on 127.0.0.1."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ammit import report
from ammit.capture import Exchange, load
from ammit.cli import main
from ammit.client import Client, OutOfScope, Response, Scope
from ammit.engine import Options, gates, scan
from ammit.identity import Identity
from ammit.lab import Lab, token

EXPECTED = {
    "/api/admin/users": "BYPASS", "/api/exports/{id}": "BYPASS", "/api/orders/{id}": "BYPASS",
    "/api/admin/stats": "LIKELY", "/api/notes/{id}": "LIKELY",
    "/api/messages/{id}": "DIFFERENT", "/api/announcements": "SHARED", "/api/me": "SHARED",
    "/api/products": "PUBLIC", "/api/admin/audit": "ENFORCED", "/api/invoices/{id}": "ENFORCED",
}


class LabCase(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().__enter__()
        self.addCleanup(self.lab.__exit__)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.args = ["--scope", self.lab.host, "--privileged", "admin"]
        for name in ("alice", "bob", "admin"):
            (self.dir / f"{name}.har").write_text(json.dumps(self.lab.har(name)), encoding="utf-8")
            self.args += ["--as", f"{name}={self.dir / name}.har"]
        self.lab.server.log.clear()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def scan(self, *extra):
        code, out, err = self.run_cli("scan", *self.args, "--delay", "0", "-o", str(self.dir / "out"), *extra)
        return code, json.loads((self.dir / "out/report.json").read_text(encoding="utf-8")), out + err

    def verdicts(self, data):
        return {e["endpoint"].split(self.lab.host)[1]: e["verdict"] for e in data["endpoints"]}


class EndToEnd(LabCase):
    def test_every_endpoint_gets_the_right_verdict(self):
        code, data, _ = self.scan()
        self.assertEqual(code, 0)
        self.assertEqual(self.verdicts(data), EXPECTED)
        self.assertEqual(data["notes"], [])

    def test_weakness_names(self):
        _, data, _ = self.scan()
        names = {e["endpoint"].split("/api/")[1]: e["weakness"] for e in data["endpoints"] if "weakness" in e}
        self.assertIn("API1:2023", names["orders/{id}"])
        self.assertIn("API5:2023", names["admin/users"])
        self.assertIn("CWE-306", names["exports/{id}"])

    def test_logout_is_never_replayed(self):
        self.scan()
        self.assertNotIn("/logout", [path for _, path, _ in self.lab.server.log])

    def test_dead_session_is_not_good_access_control(self):
        self.lab.server.expired.add("bob")
        _, data, out = self.scan()
        bob = [r for e in data["endpoints"] for r in e["replays"] if r["actor"] == "bob"]
        self.assertNotIn("ENFORCED", {r["verdict"] for r in bob})
        self.assertIn("No request proved that the session for bob works", out)

    def test_plan_sends_nothing(self):
        code, out, _ = self.run_cli("plan", *self.args)
        self.assertEqual((code, self.lab.server.log), (0, []))
        self.assertIn("Nothing was sent", out)

    def test_fail_on(self):
        self.assertEqual(self.scan("--fail-on", "bypass")[0], 1)

    def test_request_limit_is_reported(self):
        _, data, _ = self.scan("--max-requests", "10")
        self.assertLessEqual(data["requests_sent"], 13)  # plus one session check per identity
        self.assertTrue(any("Stopped at the limit of 10" in n for n in data["notes"]))

    def test_reports_hold_no_credentials_or_raw_markers(self):
        self.scan()
        for name in ("report.json", "report.html"):
            text = (self.dir / "out" / name).read_text(encoding="utf-8")
            for secret in (token("alice"), token("bob"), token("admin"), "alice@lab.test"):
                self.assertNotIn(secret, text)

    def test_session_file_replaces_captured_credentials(self):
        self.lab.server.expired.clear()
        har = json.loads((self.dir / "bob.har").read_text(encoding="utf-8"))
        for entry in har["log"]["entries"]:
            entry["request"]["headers"] = []  # what a sanitized export looks like
        (self.dir / "bob.har").write_text(json.dumps(har), encoding="utf-8")
        _, _, out = self.scan()
        self.assertIn("bob's capture has no credentials", out)
        (self.dir / "bob.txt").write_text(f"Authorization: Bearer {token('bob')}", encoding="utf-8")
        _, data, _ = self.scan("--session", f"bob={self.dir / 'bob.txt'}")
        self.assertEqual(self.verdicts(data), EXPECTED)

    def test_bad_usage(self):
        for extra in (["--methods", "GET,DELETE"], ["--marker", "bob=42"], ["--marker", "eve=eve@lab.test"],
                      ["--exclude", "("], ["--scope", "*"], ["--session", "bob"]):
            self.assertEqual(self.run_cli("scan", *self.args, *extra)[0], 2, extra)


class Safety(LabCase):
    def test_client_refuses_out_of_scope(self):
        client = Client(Scope(["other.test"]), delay=0)
        with self.assertRaises(OutOfScope):
            client.send("GET", f"http://{self.lab.host}/api/me", [], None)
        self.assertEqual(self.lab.server.log, [])

    def test_owner_credentials_never_ride_along(self):
        """alice's custom header must go when the request is replayed as bob or nobody."""
        url = f"http://{self.lab.host}/api/exports/501"
        alice = Identity("alice", [Exchange("alice", "GET", url, [("X-Tenant", "a"), ("Accept", "*/*")], None, 200, "{}")],
                         session=[("X-Tenant", "a")])
        bob = Identity("bob", session=[("Authorization", "b")])
        sent = []
        client = Client(Scope([self.lab.host]), delay=0)
        real = client.send
        client.send = lambda m, u, h, b: sent.append(dict(h)) or real(m, u, h, b)
        scan([alice, bob], client, Options())
        self.assertEqual([h.get("X-Tenant") for h in sent[:3]], ["a", None, None])
        self.assertEqual(sent[2]["Authorization"], "b")

    def test_html_report_escapes_target_content(self):
        alice = Identity("alice", load(self.dir / "alice.har", "alice"))
        run = scan([alice], Client(Scope([self.lab.host]), delay=0), Options())
        run.notes.append("<script>alert(1)</script>")
        gates(run)[0].results[0].request.url += "?<img src=x>"
        page = report.as_html(report.as_dict(run, [alice], [self.lab.host]))
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)


class FakeClient:
    """Answers from a function, for behaviour the lab does not have."""

    def __init__(self, reply):
        self.scope, self.sent, self.budget, self.reply, self.log = Scope(["a.test"]), 0, 100, reply, []

    def send(self, method, url, headers, body):
        self.sent += 1
        who = dict(headers).get("Cookie")
        self.log.append((method, who))
        return self.reply(who, len(self.log))


class Behaviour(unittest.TestCase):
    PAGE = '{"id": 7, "total": 12, "state": "open"}'

    def people(self, method):
        ex = Exchange("alice", method, "https://a.test/orders/7", [("Cookie", "A")], None, 200, self.PAGE)
        return [Identity("alice", [ex]), Identity("bob", session=[("Cookie", "B")])]

    def test_state_changing_request_is_not_repeated_as_its_owner(self):
        client = FakeClient(lambda who, n: Response(403))
        scan(self.people("POST"), client, Options(methods=("POST",)))
        self.assertEqual(client.log, [("POST", None), ("POST", "B")])

    def test_session_that_expires_into_a_200_login_page(self):
        def reply(who, n):
            if who is None:
                return Response(401)
            return Response(200, self.PAGE if who == "A" and n < 4 else "<html>please log in</html>")
        run = scan(self.people("GET"), FakeClient(reply), Options())
        self.assertTrue(any("session for alice stopped working" in note for note in run.notes))


if __name__ == "__main__":
    unittest.main()
