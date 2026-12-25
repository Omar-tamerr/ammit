"""The only place Ammit touches the network. Scope is enforced here, on every request."""

from __future__ import annotations

import gzip
import ssl
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass

from .capture import host_of

MAX_BODY = 2 * 1024 * 1024


class OutOfScope(RuntimeError):
    pass


class BudgetSpent(RuntimeError):
    pass


class Scope:
    """Exact hosts ('api.example.com', 'localhost:8000') or '*.example.com' for subdomains."""

    def __init__(self, patterns: list[str]):
        self.patterns = [p.strip().lower() for p in patterns if p.strip()]
        for p in self.patterns:
            bare = p[2:] if p.startswith("*.") else p
            if "/" in p or "*" in bare or not bare:
                raise ValueError(f"invalid scope '{p}': use a host, host:port or *.example.com")
            if p.startswith("*.") and "." not in bare:
                raise ValueError(f"scope '{p}' is too broad")

    def allows(self, url: str) -> bool:
        host = host_of(url)
        return any(
            host.endswith(p[1:]) if p.startswith("*.") else host == p for p in self.patterns
        )


@dataclass
class Response:
    status: int = 0
    text: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 300


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer to judge; following it could also leave scope."""

    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, scope: Scope, *, delay=0.2, timeout=15.0, budget=1000, proxy=None, verify=True):
        self.scope, self.delay, self.timeout, self.budget = scope, delay, timeout, budget
        self.sent = 0
        self._last = 0.0
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}),
            urllib.request.HTTPSHandler(context=context),
            _NoRedirect,
        )

    def send(self, method: str, url: str, headers: list[tuple[str, str]], body: bytes | None) -> Response:
        if not self.scope.allows(url):
            raise OutOfScope(url)
        if self.sent >= self.budget:
            raise BudgetSpent()
        wait = self._last + self.delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.sent += 1
        try:
            request = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
            with self._opener.open(request, timeout=self.timeout) as reply:
                return Response(reply.status, _decode(reply))
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    return Response(exc.code, _decode(exc))
                except OSError:
                    return Response(exc.code)
        except (OSError, ValueError) as exc:
            return Response(error=str(getattr(exc, "reason", exc)) or type(exc).__name__)
        except Exception as exc:  # http.client raises its own family on malformed replies
            return Response(error=type(exc).__name__)
        finally:
            self._last = time.monotonic()


def _decode(reply) -> str:
    raw = reply.read(MAX_BODY)
    encoding = (reply.headers.get("Content-Encoding") or "").lower()
    try:
        if encoding == "gzip":
            raw = gzip.decompress(raw)
        elif encoding == "deflate":
            raw = zlib.decompress(raw)
    except (OSError, EOFError, zlib.error):
        pass
    return raw.decode(reply.headers.get_content_charset() or "utf-8", "replace")
