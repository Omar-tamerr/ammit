import base64
import json
import tempfile
import unittest
from pathlib import Path

from ammit.capture import CaptureError, Exchange, load
from ammit.client import Scope
from ammit.identity import Identity, credential_in_url, drop_shared_markers, read_session
from ammit.lab import token


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, content, name="f"):
        path = Path(self.tmp.name) / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def test_har(self):
        entry = {
            "request": {"method": "post", "url": "https://a.test/x",
                        "headers": [{"name": ":authority", "value": "a.test"}, {"name": "Cookie", "value": "s=1"}],
                        "postData": {"params": [{"name": "q", "value": "a b"}]}},
            "response": {"status": 200, "content": {"text": base64.b64encode(b"hi").decode(), "encoding": "base64"}},
        }
        har = b"\xef\xbb\xbf" + json.dumps({"log": {"entries": [entry]}}).encode()
        (ex,) = load(self.write(har), "alice")
        self.assertEqual((ex.method, ex.headers, ex.body, ex.response),
                         ("POST", [("Cookie", "s=1")], b"q=a+b", "hi"))

    def test_burp(self):
        def b64(raw):
            return base64.b64encode(raw).decode()
        sent = b64(b"GET /orders/7 HTTP/1.1\r\nHost: a.test\r\nCookie: s=1\r\n\r\n")
        answer = b64(b'HTTP/1.1 200 OK\r\n\r\n{"id":7}')
        xml = f"""<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]>
<items><item><url><![CDATA[https://a.test/orders/7]]></url><method><![CDATA[GET]]></method>
<request base64="true">{sent}</request>
<status>200</status><response base64="true">{answer}</response></item></items>"""
        (ex,) = load(self.write(xml), "alice")
        self.assertEqual((ex.method, ex.path, ex.status, ex.response), ("GET", "/orders/7", 200, '{"id":7}'))
        self.assertIn(("Cookie", "s=1"), ex.headers)

    def test_bad_files(self):
        for content in ("", "hello", "{}", "<html></html>", "<items>"):
            with self.assertRaises(CaptureError, msg=content):
                load(self.write(content), "alice")
        with self.assertRaises(CaptureError):
            load(Path(self.tmp.name) / "missing", "alice")

    def test_session_file(self):
        path = self.write("# note\nAuthorization: Bearer a:b\n\nX-Key: 1\n")
        self.assertEqual(read_session(path), [("Authorization", "Bearer a:b"), ("X-Key", "1")])
        with self.assertRaises(CaptureError):
            read_session(self.write("just-a-token"))


class Templates(unittest.TestCase):
    def test_ids_collapse_and_words_stay(self):
        cases = {
            "https://a.test/api/v2/orders/501": "GET a.test/api/v2/orders/{id}",
            "https://a.test/u/3f2b8c1e-1111-4222-8333-abcdefabcdef/files": "GET a.test/u/{id}/files",
            "https://a.test:8443/inv/INV-204?b=1&a=2": "GET a.test:8443/inv/{id}?a&b",
            "https://a.test/u/alice@lab.test": "GET a.test/u/{id}",
            "https://a.test/account-settings": "GET a.test/account-settings",
        }
        for url, expected in cases.items():
            self.assertEqual(Exchange("a", "GET", url).template, expected)

    def test_query_order_does_not_matter(self):
        one, two = (Exchange("a", "GET", f"https://a.test/x?{q}") for q in ("a=1&b=2", "b=2&a=1"))
        self.assertEqual(one.key, two.key)


class Sessions(unittest.TestCase):
    def test_credentials_stay_on_their_host(self):
        alice = Identity("alice", [
            Exchange("alice", "GET", "https://a.test/", [("Cookie", "old")]),
            Exchange("alice", "GET", "https://a.test/", [("cookie", "new")]),
            Exchange("alice", "GET", "https://b.test/", [("Authorization", "b-only")]),
        ])
        self.assertEqual(alice.auth_for("a.test"), [("cookie", "new")])
        self.assertEqual(alice.auth_for("c.test"), [])

    def test_markers_come_from_the_jwt_and_exclude_shared_values(self):
        alice = Identity("alice", [Exchange("alice", "GET", "https://a.test/",
                                            [("Authorization", f"Bearer {token('alice')}")])])
        alice.learn_markers()
        self.assertEqual(alice.markers, {"alice@lab.test"})
        alice.markers.add("tenant-77")
        bob = Identity("bob", markers={"tenant-77", "bob@lab.test"})
        drop_shared_markers([alice, bob])
        self.assertEqual((alice.markers, bob.markers), ({"alice@lab.test"}, {"bob@lab.test"}))

    def test_credentials_in_urls(self):
        self.assertTrue(credential_in_url("https://a.test/f?Access_Token=1"))
        self.assertFalse(credential_in_url("https://a.test/f?page=1"))


class Scopes(unittest.TestCase):
    def test_matching(self):
        scope = Scope(["api.lab.test", "*.shop.test", "localhost:8000"])
        for url in ("https://API.lab.test/x", "https://a.b.shop.test/", "http://localhost:8000/"):
            self.assertTrue(scope.allows(url), url)
        for url in ("https://lab.test/", "https://api.lab.test.evil.test/", "https://shop.test/",
                    "https://evilshop.test/", "http://localhost:9000/", "https://api.lab.test:8443/",
                    "https://api.lab.test@evil.test/"):
            self.assertFalse(scope.allows(url), url)

    def test_too_broad(self):
        for pattern in ("*", "*.com", "https://a.test", "a.*.test"):
            with self.assertRaises(ValueError, msg=pattern):
                Scope([pattern])


if __name__ == "__main__":
    unittest.main()
