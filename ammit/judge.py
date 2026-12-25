"""Decide what a replay means. Pure functions: no network, no state."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field

from .capture import Exchange
from .client import Response

BYPASS = "BYPASS"              # the owner's own data came back to someone else
LIKELY = "LIKELY"              # same content, strong context, but no identifying value in it
REVIEW = "REVIEW"              # worth a look by hand
SHARED = "SHARED"              # the other identity uses this request in its own capture
PUBLIC = "PUBLIC"              # anonymous gets the same content, nothing personal in it
DIFFERENT = "DIFFERENT"        # 2xx, but not the owner's content
ENFORCED = "ENFORCED"          # refused
INCONCLUSIVE = "INCONCLUSIVE"  # the test could not tell

FINDINGS = (BYPASS, LIKELY, REVIEW)
ORDER = (BYPASS, LIKELY, REVIEW, INCONCLUSIVE, DIFFERENT, SHARED, PUBLIC, ENFORCED)

SAME = 0.9
PARTIAL = 0.5


@dataclass
class Verdict:
    kind: str
    reason: str
    evidence: list[str] = field(default_factory=list)


def leaves(text: str) -> Counter:
    """Break a body into comparable pieces: JSON leaves with their path, else lines."""
    text = text.strip()
    if not text:
        return Counter()
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return Counter(line.strip() for line in text.splitlines() if line.strip())
    out: Counter = Counter()
    stack = [("$", data)]
    while stack:
        path, node = stack.pop()
        if isinstance(node, dict) and node:
            stack.extend((f"{path}.{k}", v) for k, v in node.items())
        elif isinstance(node, list) and node:
            stack.extend((f"{path}[]", v) for v in node)
        else:
            out[(path, json.dumps(node))] += 1
    return out


def overlap(captured: str, control: str, replay: str) -> tuple[float, int]:
    """How much of the owner's stable content the replay returned, and how much there was.

    Anything that changed between the capture and the control (timestamps, nonces)
    says nothing about access, so it is left out when enough remains without it.
    """
    owner = leaves(control)
    stable = owner & leaves(captured)
    if sum(stable.values()) * 2 >= sum(owner.values()):
        owner = stable
    size = sum(owner.values())
    if not size:
        return 0.0, 0
    return sum((owner & leaves(replay)).values()) / size, size


def markers_in(markers: set[str], text: str) -> set[str]:
    """Whole-value matches only: id 10023 must not match inside 9100234."""
    try:
        text = json.dumps(json.loads(text), ensure_ascii=False)  # undo escaped characters
    except (ValueError, RecursionError):
        pass
    return {m for m in markers if re.search(rf"(?<!\w){re.escape(m)}(?!\w)", text, re.I)}


def mask(value: str) -> str:
    """Enough to recognise a value in a report without publishing it."""
    if "@" in value:
        local, _, domain = value.partition("@")
        return f"{local[:1]}***@{domain}"
    return f"{value[:3]}***{value[-2:]}"


def judge(
    request: Exchange,
    control: Response,
    replay: Response,
    *,
    markers: set[str],
    anonymous: Response | None = None,
    native: Exchange | None = None,
    is_anonymous: bool = False,
    crosses_privilege: bool = False,
) -> Verdict:
    """Judge one identity's replay of a request captured from its owner."""
    if not control.ok:
        got = control.error or f"HTTP {control.status}"
        return Verdict(INCONCLUSIVE, f"the owner's own replay failed ({got})")
    if replay.error:
        return Verdict(INCONCLUSIVE, f"request failed ({replay.error})")
    if replay.status in (401, 403, 404) or 300 <= replay.status < 400:
        return Verdict(ENFORCED, f"HTTP {replay.status}")
    if not replay.ok:
        return Verdict(INCONCLUSIVE, f"HTTP {replay.status} is neither access nor a clear refusal")

    # A value the request itself carries may only be echoed back, so it proves nothing.
    sent = request.url + (request.body or b"").decode("utf-8", "replace")
    proof = markers_in(markers, control.text) & markers_in(markers, replay.text)
    proof -= markers_in(markers, sent)
    if native is not None:
        proof -= markers_in(markers, native.response)
    if proof:
        who = "without any login" if is_anonymous else "to another identity"
        return Verdict(BYPASS, f"returned the owner's data {who}", sorted(mask(p) for p in proof))

    score, size = overlap(request.response, control.text, replay.text)
    if is_anonymous:
        if score >= SAME:
            return Verdict(PUBLIC, "same content without a login")
        return Verdict(DIFFERENT, "2xx, but not the owner's content")
    if anonymous is not None and anonymous.ok:
        if overlap(request.response, control.text, anonymous.text)[0] >= SAME:
            return Verdict(PUBLIC, "anonymous gets the same content")
    if native is not None:
        return Verdict(SHARED, "this identity makes the same request in its own capture")
    if not size:
        return Verdict(REVIEW, "2xx with an empty body")
    if score >= SAME:
        if size < 2:
            return Verdict(REVIEW, "same answer, but too little content to tell")
        if crosses_privilege:
            return Verdict(LIKELY, "a privileged request gave a lower role the same content")
        if request.has_object_id:
            return Verdict(LIKELY, "same object content, and this identity never requested it itself")
        return Verdict(REVIEW, "same content, and this identity never requested it itself")
    if score >= PARTIAL:
        return Verdict(REVIEW, f"{score:.0%} of the owner's content came back")
    return Verdict(DIFFERENT, "2xx, but not the owner's content")
