"""Who each session belongs to: its credentials and the values that prove its data."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .capture import CaptureError, Exchange

AUTH_HEADERS = {
    "authorization", "cookie", "x-api-key", "api-key", "x-auth-token", "x-access-token",
    "x-session-token", "x-csrf-token", "x-xsrf-token", "csrf-token",
}
# A credential in the URL travels with the request, so swapping headers proves nothing.
URL_CREDENTIALS = {
    "access_token", "token", "auth", "auth_token", "api_key", "apikey", "key", "jwt",
    "session", "sessionid", "sid", "sig", "signature", "x-amz-signature",
}
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.(eyJ[A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*")
JWT_CLAIMS = ("email", "preferred_username", "username", "upn", "sub", "user_id", "uid", "phone_number")
MIN_MARKER = 5  # shorter values ("42", "bob") turn up in unrelated content
ANON = "anonymous"


@dataclass
class Identity:
    name: str
    exchanges: list[Exchange] = field(default_factory=list)
    session: list[tuple[str, str]] | None = None
    markers: set[str] = field(default_factory=set)
    privileged: bool = False
    auth_names: set[str] = field(default_factory=lambda: set(AUTH_HEADERS))

    def auth_for(self, host: str) -> list[tuple[str, str]]:
        """Credentials for one host. A capture's credentials never cross hosts."""
        if self.session is not None:
            return list(self.session)
        latest: dict[str, tuple[str, str]] = {}
        for ex in self.exchanges:
            if ex.host == host:
                for name, value in ex.headers:
                    if name.lower() in self.auth_names and value:
                        latest[name.lower()] = (name, value)
        return list(latest.values())

    def learn_markers(self) -> None:
        """Add who the JWT says this is. Decoded locally, never verified or sent anywhere."""
        headers = [h for ex in self.exchanges for h in ex.headers] + list(self.session or [])
        for name, value in headers:
            if name.lower() in self.auth_names:
                self.markers |= jwt_identity(value)


def jwt_identity(value: str) -> set[str]:
    found = set()
    for match in JWT.finditer(value):
        segment = match.group(1)
        try:
            claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        except (ValueError, binascii.Error):
            continue
        if isinstance(claims, dict):
            for claim in JWT_CLAIMS:
                text = str(claims.get(claim) or "")
                if len(text) >= MIN_MARKER:
                    found.add(text)
    return found


def read_session(path: str | Path) -> list[tuple[str, str]]:
    """A session file holds raw header lines, e.g. 'Authorization: Bearer ...'."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise CaptureError(f"cannot read {path}: {exc.strerror}") from exc
    headers = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip() or not value.strip():
            raise CaptureError(f"{path}: expected 'Header: value' lines")
        headers.append((name.strip(), value.strip()))
    if not headers:
        raise CaptureError(f"{path}: no headers found")
    return headers


def credential_in_url(url: str) -> bool:
    return any(name.lower() in URL_CREDENTIALS for name, _ in parse_qsl(urlsplit(url).query))


def drop_shared_markers(identities: list[Identity]) -> None:
    """A value two identities both carry (a tenant id, say) identifies neither."""
    seen = Counter(marker for identity in identities for marker in identity.markers)
    for identity in identities:
        identity.markers = {m for m in identity.markers if seen[m] == 1}
