"""Read captured traffic (HAR or Burp "Save items" XML) into plain exchanges."""

from __future__ import annotations

import base64
import binascii
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

SAFE_METHODS = ("GET", "HEAD")

STATIC = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|webm|mp3)$", re.I
)
UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", re.I)
HEXID = re.compile(r"^[0-9a-f]{16,}$", re.I)
# Letters and digits mixed, long enough to be an identifier and not a word like "v2".
MIXED = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{8,}$")
PREFIXED = re.compile(r"^[A-Za-z]{1,8}[-_]\d+$")


class CaptureError(ValueError):
    """The capture file cannot be used."""


@dataclass
class Exchange:
    """One captured request and the answer it got."""

    identity: str
    method: str
    url: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes | None = None
    status: int = 0
    response: str = ""

    @property
    def host(self) -> str:
        return host_of(self.url)

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    @property
    def key(self) -> tuple:
        """Same key means the same request, whatever order the query was in."""
        query = tuple(sorted(parse_qsl(urlsplit(self.url).query, keep_blank_values=True)))
        return (self.method, self.host, self.path, query, self.body or b"")

    @property
    def template(self) -> str:
        """GET api.example.com/orders/{id}?page, so sibling objects group together."""
        parts = ["{id}" if is_identifier(p) else p for p in self.path.split("/")]
        names = sorted({n for n, _ in parse_qsl(urlsplit(self.url).query, keep_blank_values=True)})
        query = "?" + "&".join(names) if names else ""
        return f"{self.method} {self.host}{'/'.join(parts)}{query}"

    @property
    def has_object_id(self) -> bool:
        if any(is_identifier(p) for p in self.path.split("/")):
            return True
        return any(is_identifier(v) for _, v in parse_qsl(urlsplit(self.url).query))

    @property
    def is_static(self) -> bool:
        return bool(STATIC.search(self.path))


def host_of(url: str) -> str:
    """Lower-case host, with the port only when it is not the scheme's default."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and port != {"http": 80, "https": 443}.get(parts.scheme):
        return f"{host}:{port}"
    return host


def is_identifier(value: str) -> bool:
    return bool(
        value.isdigit()
        or UUID.match(value)
        or HEXID.match(value)
        or PREFIXED.match(value)
        or MIXED.match(value)
        or re.match(r"^[^@/\s]+@[^@/\s]+\.[^@/\s]+$", value)
    )


def load(path: str | Path, identity: str) -> list[Exchange]:
    """Load a capture, picking the format from its content."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise CaptureError(f"cannot read {path}: {exc.strerror}") from exc
    head = raw.lstrip(b"\xef\xbb\xbf \t\r\n")[:1]
    if head == b"{":
        return _load_har(raw, identity, path)
    if head == b"<":
        return _load_burp(raw, identity, path)
    raise CaptureError(f"{path}: expected a HAR file or a Burp XML export")


def _load_har(raw: bytes, identity: str, path) -> list[Exchange]:
    try:
        entries = json.loads(raw.decode("utf-8-sig"))["log"]["entries"]
    except (ValueError, KeyError, TypeError) as exc:
        raise CaptureError(f"{path}: not a valid HAR file") from exc
    out = []
    for entry in entries:
        request, response = entry.get("request") or {}, entry.get("response") or {}
        url = request.get("url", "")
        if urlsplit(url).scheme not in ("http", "https"):
            continue
        headers = [
            (h.get("name", ""), h.get("value", ""))
            for h in request.get("headers") or []
            if h.get("name") and not h["name"].startswith(":")
        ]
        out.append(
            Exchange(
                identity=identity,
                method=request.get("method", "GET").upper(),
                url=url,
                headers=headers,
                body=_har_body(request.get("postData")),
                status=int(response.get("status") or 0),
                response=_har_text(response.get("content") or {}),
            )
        )
    return out


def _har_body(post: dict | None) -> bytes | None:
    if not post:
        return None
    if post.get("text"):
        return post["text"].encode("utf-8")
    if post.get("params"):
        return urlencode([(p.get("name", ""), p.get("value", "")) for p in post["params"]]).encode()
    return None


def _har_text(content: dict) -> str:
    text = content.get("text") or ""
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return ""
    return text


def _load_burp(raw: bytes, identity: str, path) -> list[Exchange]:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise CaptureError(f"{path}: not valid XML ({exc})") from exc
    if root.tag != "items":
        raise CaptureError(f'{path}: not a Burp "Save items" export')
    out = []
    for item in root.iter("item"):
        url = (item.findtext("url") or "").strip()
        if urlsplit(url).scheme not in ("http", "https"):
            continue
        head, body = _split_message(_burp_bytes(item.find("request")))
        _, answer = _split_message(_burp_bytes(item.find("response")))
        lines = head.decode("latin-1").splitlines()
        headers = [
            (name.strip(), value.strip())
            for name, sep, value in (line.partition(":") for line in lines[1:])
            if sep and name.strip()
        ]
        status = (item.findtext("status") or "").strip()
        out.append(
            Exchange(
                identity=identity,
                method=(item.findtext("method") or "GET").strip().upper(),
                url=url,
                headers=headers,
                body=body or None,
                status=int(status) if status.isdigit() else 0,
                response=answer.decode("utf-8", "replace"),
            )
        )
    return out


def _burp_bytes(node) -> bytes:
    if node is None or not node.text:
        return b""
    if node.get("base64") == "true":
        try:
            return base64.b64decode(node.text)
        except (binascii.Error, ValueError):
            return b""
    return node.text.encode("utf-8")


def _split_message(raw: bytes) -> tuple[bytes, bytes]:
    for sep in (b"\r\n\r\n", b"\n\n"):
        if sep in raw:
            head, body = raw.split(sep, 1)
            return head, body
    return raw, b""
