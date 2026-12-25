import json
import unittest

from ammit.capture import Exchange
from ammit.client import Response
from ammit.judge import (BYPASS, DIFFERENT, ENFORCED, INCONCLUSIVE, LIKELY, PUBLIC, REVIEW, SHARED,
                         judge, markers_in, mask, overlap)

ORDER_BODY = json.dumps({"id": 501, "total": 99, "email": "alice@lab.test"})
PLAIN_BODY = json.dumps({"id": 501, "total": 99, "note": "fragile"})
ALICE = {"alice@lab.test"}


def request(body=ORDER_BODY, url="https://api.lab.test/orders/501", **kw):
    return Exchange("alice", "GET", url, status=200, response=body, **kw)


def weigh(replay, body=ORDER_BODY, req=None, **kw):
    kw.setdefault("markers", ALICE)
    return judge(req or request(body), Response(200, body), replay, **kw).kind


class Verdicts(unittest.TestCase):
    def test_owner_data_is_a_bypass(self):
        self.assertEqual(weigh(Response(200, ORDER_BODY)), BYPASS)

    def test_owner_data_without_login_is_a_bypass(self):
        self.assertEqual(weigh(Response(200, ORDER_BODY), is_anonymous=True), BYPASS)

    def test_refusals(self):
        for status in (301, 302, 401, 403, 404):
            self.assertEqual(weigh(Response(status, ORDER_BODY)), ENFORCED, status)

    def test_errors_are_not_refusals(self):
        for reply in (Response(400), Response(429), Response(500), Response(error="timed out")):
            self.assertEqual(weigh(reply), INCONCLUSIVE, reply)

    def test_failed_control_proves_nothing(self):
        verdict = judge(request(), Response(401), Response(403), markers=ALICE)
        self.assertEqual(verdict.kind, INCONCLUSIVE)

    def test_refusal_with_200(self):
        self.assertEqual(weigh(Response(200, '{"error":"denied"}')), DIFFERENT)

    def test_echoed_value_is_not_proof(self):
        req = request(url="https://api.lab.test/users/alice@lab.test")
        reply = Response(200, '{"error":"no access to alice@lab.test"}')
        self.assertEqual(weigh(reply, req=req), DIFFERENT)

    def test_same_object_without_marker_is_likely(self):
        self.assertEqual(weigh(Response(200, PLAIN_BODY), PLAIN_BODY), LIKELY)

    def test_same_page_without_object_is_review(self):
        req = request(PLAIN_BODY, url="https://api.lab.test/settings")
        self.assertEqual(weigh(Response(200, PLAIN_BODY), PLAIN_BODY, req), REVIEW)

    def test_privileged_page_is_likely(self):
        req = request(PLAIN_BODY, url="https://api.lab.test/admin")
        self.assertEqual(weigh(Response(200, PLAIN_BODY), PLAIN_BODY, req, crosses_privilege=True), LIKELY)

    def test_public_content(self):
        same = Response(200, PLAIN_BODY)
        self.assertEqual(weigh(same, PLAIN_BODY, anonymous=same), PUBLIC)
        self.assertEqual(weigh(same, PLAIN_BODY, is_anonymous=True), PUBLIC)

    def test_shared_when_actor_uses_it_too(self):
        self.assertEqual(weigh(Response(200, ORDER_BODY), native=request()), SHARED)

    def test_leak_through_a_page_the_actor_also_uses(self):
        """bob normally sees himself at /me; getting alice there is still a leak."""
        own = request('{"email":"bob@lab.test"}')
        self.assertEqual(weigh(Response(200, ORDER_BODY), native=own), BYPASS)

    def test_tiny_or_empty_answers_are_only_review(self):
        self.assertEqual(weigh(Response(200, "[]"), "[]"), REVIEW)
        self.assertEqual(weigh(Response(200, ""), ""), REVIEW)


class Comparison(unittest.TestCase):
    def test_changing_values_are_ignored(self):
        def body(ts):
            return json.dumps({"a": 1, "b": 2, "c": 3, "ts": ts})
        self.assertEqual(overlap(body(1), body(2), body(3))[0], 1.0)

    def test_html_is_compared_by_line(self):
        self.assertEqual(overlap("<p>a\n<p>b", "<p>a\n<p>b", "<p>a\n<p>c")[0], 0.5)

    def test_markers_match_whole_values(self):
        self.assertEqual(markers_in({"10023"}, '{"id": 9100234}'), set())
        self.assertEqual(markers_in({"10023"}, '{"id": 10023}'), {"10023"})
        self.assertEqual(markers_in({"alice@lab.test"}, "malice@lab.test"), set())

    def test_markers_match_escaped_json(self):
        self.assertEqual(markers_in({"José Díaz"}, json.dumps({"n": "José Díaz"})), {"José Díaz"})

    def test_mask_hides_the_value(self):
        self.assertEqual(mask("alice@lab.test"), "a***@lab.test")
        self.assertNotIn("555-0100", mask("+1-555-0100"))


if __name__ == "__main__":
    unittest.main()
